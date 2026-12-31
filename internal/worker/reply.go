package worker

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/billing/measure"
	"morse/backend/internal/health"
	"morse/backend/internal/upstream"
)

type replyPhase uint8

const (
	unclaimed replyPhase = iota
	keptAlive
	claimed
	bodyBegun
	lost
)

func (p replyPhase) holdsTheReply() bool {
	switch p {
	case claimed, bodyBegun:
		return true
	case unclaimed, keptAlive, lost:
		return false
	}
	panic("worker: unhandled replyPhase")
}

type replyWriter struct {
	mu        sync.Mutex
	outer     http.ResponseWriter
	header    http.Header
	at        replyPhase
	firstBody time.Time
	writeErr  error
	claim     func() bool
	heldCode  int
	status    int
	bodyHash  hash.Hash
	since     time.Time
	firstByte atomic.Int64
}

var errLostTheReply = errors.New("worker: another endpoint's call began the reply first")

func newReplyWriter(outer http.ResponseWriter) *replyWriter {
	return &replyWriter{outer: outer, header: http.Header{}}
}

func claiming(outer http.ResponseWriter, since time.Time, claim func() bool) *replyWriter {
	w := newReplyWriter(outer)
	w.claim, w.since = claim, since
	return w
}

func (w *replyWriter) firstByteAfter() time.Duration { return time.Duration(w.firstByte.Load()) }

func (w *replyWriter) phase() replyPhase {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.at
}

func (w *replyWriter) enterLocked(next replyPhase) {
	w.at = next
}

func (w *replyWriter) unsent(callErr error) bool {
	return callErr != nil && w.phase() == unclaimed
}

func (w *replyWriter) keptAliveOn(callErr error) bool {
	return callErr != nil && w.phase() == keptAlive
}

func (w *replyWriter) writeError() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.writeErr
}

func (w *replyWriter) Header() http.Header { return w.header }

func (w *replyWriter) holdsItsHeaderUntilItsFirstBodyByte() bool { return w.claim != nil }

func (w *replyWriter) WriteHeader(code int) {
	if !w.holdsItsHeaderUntilItsFirstBodyByte() {
		w.mu.Lock()
		w.sendHeaderLocked(code)
		w.mu.Unlock()
		return
	}
	w.mu.Lock()
	if w.heldCode == 0 {
		w.heldCode = code
	}
	w.mu.Unlock()
}

func (w *replyWriter) enableBodyHash() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.bodyHash == nil {
		w.bodyHash = sha256.New()
	}
}

func (w *replyWriter) bodySHA256() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.bodyHash == nil {
		return ""
	}
	return hex.EncodeToString(w.bodyHash.Sum(nil))
}

func (w *replyWriter) statusCode() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.status
}

func (w *replyWriter) claimFromLeg(legHeader http.Header, code int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch w.at {
	case unclaimed:
		for name, values := range legHeader {
			w.header[name] = values
		}
		w.sendHeaderLocked(code)
	case keptAlive:
		w.enterLocked(claimed)
	case claimed, bodyBegun, lost:
	}
}

func (w *replyWriter) keepAlivePing() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch w.at {
	case claimed, bodyBegun, lost:
		return false
	case unclaimed:
		w.header.Set("Content-Type", eventStreamType)
		setEventStreamHeaders(w.header)
		outer := w.outer.Header()
		for name, values := range w.header {
			outer[name] = values
		}
		w.status = http.StatusOK
		w.enterLocked(keptAlive)
		w.outer.WriteHeader(http.StatusOK)
	case keptAlive:
	}
	const ping = ": keepalive\n\n"
	n, err := io.WriteString(w.outer, ping)
	if w.bodyHash != nil && n > 0 {
		_, _ = io.WriteString(w.bodyHash, ping[:n])
	}
	if err == nil {
		err = http.NewResponseController(w.outer).Flush()
	}
	if w.writeErr == nil {
		w.writeErr = err
	}
	return err == nil
}

func (w *replyWriter) sendHeaderLocked(code int) {
	switch w.at {
	case claimed, bodyBegun, lost:
		return
	case keptAlive:
		w.enterLocked(claimed)
		return
	case unclaimed:
	}
	if w.claim != nil && !w.claim() {
		w.enterLocked(lost)
		return
	}
	w.enterLocked(claimed)
	w.status = code
	if parent, ok := w.outer.(*replyWriter); ok {
		parent.claimFromLeg(w.header, code)
		return
	}
	outer := w.outer.Header()
	for name, values := range w.header {
		outer[name] = values
	}
	w.outer.WriteHeader(code)
}

func (w *replyWriter) sendHeldHeaderOfAnEmptyReply() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.heldCode != 0 {
		w.sendHeaderLocked(w.heldCode)
	}
}

func (w *replyWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(p) == 0 && w.at == unclaimed && w.holdsItsHeaderUntilItsFirstBodyByte() {
		return 0, nil
	}
	if len(p) > 0 && w.claim != nil && w.firstByte.Load() == 0 {
		w.firstByte.Store(int64(max(time.Since(w.since), 1)))
	}
	if len(p) > 0 && w.firstBody.IsZero() {
		// why: stamped before the header goes out, which the proxy times as its first write. A later stamp counts a slow
		// header write as the vendor's wait, which puts the proxy's dispatch mark before the hand-off and drops its sample.
		w.firstBody = time.Now()
	}
	w.sendHeaderLocked(cmp.Or(w.heldCode, http.StatusOK))
	if w.at == lost {
		return 0, errLostTheReply
	}
	if w.at == claimed && len(p) > 0 {
		w.enterLocked(bodyBegun)
	}
	n, err := w.outer.Write(p)
	if w.bodyHash != nil && n > 0 {
		w.bodyHash.Write(p[:n])
	}
	if w.writeErr == nil {
		w.writeErr = err
	}
	return n, err
}

func (w *replyWriter) FlushError() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.at == lost {
		return errLostTheReply
	}
	if w.at == unclaimed && w.holdsItsHeaderUntilItsFirstBodyByte() {
		return nil
	}
	err := http.NewResponseController(w.outer).Flush()
	if w.writeErr == nil {
		w.writeErr = err
	}
	return err
}

func (w *replyWriter) streamed() bool { return streamed(w.header.Get("Content-Type")) }

func (w *replyWriter) observed(ctx context.Context, callErr error, cutForCaller bool, opened, returned time.Time) health.Observation {
	w.mu.Lock()
	began := w.at == bodyBegun
	writeErr := w.writeErr
	firstBody := w.firstBody
	w.mu.Unlock()
	evidence := evidenceOf(ctx, callErr, writeErr, began)
	if cutForCaller {
		evidence.Cut = health.CutByCaller
	}
	o := health.Observation{Outcome: health.Classify(evidence), Duration: returned.Sub(opened)}
	if began && w.streamed() {
		o.TTFT = firstBody.Sub(opened)
	}
	refused, isRefusal := errors.AsType[upstream.Refused](callErr)
	o.QuotaRefused = isRefusal && o.Outcome == health.UpstreamUnavailable && refused.QuotaRefused()
	return o
}

// why: the relay's policy refusal is no endpoint's result, so it reads throttled rather than ok, and it is answered only
// once every byte and the flush went through.
func answer(rw *replyWriter, a HeldRefusal) Measured {
	if a.Wait > 0 {
		apierr.SetRetryAfter(rw, a.Wait)
	}
	apierr.WriteError(rw, a.Error)
	flushed := rw.FlushError()
	return Measured{
		Measurement: measure.Measurement{Outcome: measure.Failed}, Unserved: true,
		Answered: cmp.Or(rw.writeError(), flushed) == nil, Health: health.Observation{Outcome: health.Throttled},
	}
}
