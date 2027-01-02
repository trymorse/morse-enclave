package worker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/billing/measure"
	"morse/backend/internal/health"
	"morse/backend/internal/media"
)

type opened interface {
	cut(reason measure.Cut)
	startRequests() *requestLog
}

type runs interface {
	run(ctx context.Context, w *InProcess, h Handle, g Grant, reply http.ResponseWriter) Measured
}

type submits interface {
	submit(w *InProcess, g JobGrant, reply http.ResponseWriter, accepted func(media.Submitted)) Measured
}

type sealedReopen struct {
	pattern       string
	method        string
	path          string
	query         string
	header        http.Header
	body          []byte
	cek           [32]byte
	veilHead      json.RawMessage
	creditsOnly   bool
	veilPartition string
	clipKey       string
	receiptNonce  string
	direct        *DirectSink
	chat          *cachedChat
}

type entry struct {
	opened
	phase     phase
	expire    *time.Timer
	cek       *[32]byte
	reopen    *sealedReopen
	direct    *DirectSink
	acked     chan struct{}
	leave     func()
	counted   <-chan Count
	stopCount context.CancelFunc
}

type leaver interface{ leave() }

type phase uint8

const (
	waiting phase = iota
	running
	counting
)

const OpenedFor = 30 * time.Second

func (w *InProcess) keep(o Opening, run opened) Handle {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.last++
	h := Handle{w.last}
	if o.direct != nil {
		o.direct.setHandle(h)
	}
	e := &entry{opened: run, cek: o.cek, reopen: o.reopen, direct: o.direct, acked: make(chan struct{}, 1)}
	e.expire = time.AfterFunc(OpenedFor, func() { w.forget(h) })
	w.opened[h] = e
	return h
}

func (w *InProcess) keepReopen(r *sealedReopen) Handle {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.last++
	h := Handle{w.last}
	e := &entry{reopen: r, acked: make(chan struct{}, 1)}
	e.expire = time.AfterFunc(OpenedFor, func() { w.forget(h) })
	w.opened[h] = e
	return h
}

func (w *InProcess) Held() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.opened)
}

func (w *InProcess) entry(h Handle) *entry {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.opened[h]
}

func (w *InProcess) forget(h Handle) {
	w.mu.Lock()
	defer w.mu.Unlock()
	// Only a handle no run claimed lets go of its veil here. A timer that fired as start claimed the handle runs this
	// after start, and the run, which still needs the veil, drops it itself.
	if e := w.opened[h]; e != nil && e.phase == waiting {
		if veiled, ok := e.opened.(interface{ dropVeil() }); ok {
			veiled.dropVeil()
		}
	}
	delete(w.opened, h)
}

func (w *InProcess) popReopen(h Handle) (*sealedReopen, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	e := w.opened[h]
	if e == nil || e.phase != waiting || e.reopen == nil {
		return nil, false
	}
	e.expire.Stop()
	if veiled, ok := e.opened.(interface{ dropVeil() }); ok {
		veiled.dropVeil()
	}
	delete(w.opened, h)
	return e.reopen, true
}

func (w *InProcess) start(h Handle, reply http.ResponseWriter) (*entry, *sealedReply) {
	w.mu.Lock()
	defer w.mu.Unlock()
	e := w.opened[h]
	if e == nil || e.phase != waiting || e.opened == nil {
		return nil, nil
	}
	e.expire.Stop()
	e.reopen = nil
	e.phase = running
	l, leaves := reply.(leaver)
	var sealed *sealedReply
	if e.cek != nil {
		sealed = newSealedReply(reply, *e.cek)
		// why: a stopped kept reply is still read and stored, and opens only if its final frame goes out. So the seal hears
		// the leave and takes no more text, while the link under it still carries the frames that end the reply.
		l = sealed
	}
	if leaves {
		e.leave = l.leave
	}
	return e, sealed
}

func (w *InProcess) ran(h Handle, m Measured) {
	w.mu.Lock()
	defer w.mu.Unlock()
	e := w.opened[h]
	switch {
	case e == nil:
	case m.Deferred:
		e.phase, e.leave = waiting, nil
		e.expire.Reset(OpenedFor)
	case m.Follow == FollowNone:
		delete(w.opened, h)
	default:
		e.phase, e.leave, e.counted = counting, nil, m.Counted
		e.expire.Reset(OpenedFor)
	}
}

func (w *InProcess) ack(h Handle) bool {
	e := w.entry(h)
	if e == nil {
		return false
	}
	select {
	case e.acked <- struct{}{}:
	default:
	}
	return true
}

func (w *InProcess) takeCount(h Handle) <-chan Count {
	w.mu.Lock()
	defer w.mu.Unlock()
	e := w.opened[h]
	if e == nil || e.phase != counting {
		return nil
	}
	counted := e.counted
	e.counted = nil
	return counted
}

func (w *InProcess) Run(ctx context.Context, h Handle, g Grant, reply http.ResponseWriter) Measured {
	ctx = context.WithValue(ctx, runStartKey{}, time.Now())
	return w.serve(h, reply, func(e *entry, reply http.ResponseWriter) Measured {
		r, ok := e.opened.(runs)
		if !ok {
			return unrunnable(reply)
		}
		return r.run(ctx, w, h, g, reply)
	})
}

func (w *InProcess) Submit(_ context.Context, h Handle, g JobGrant, reply http.ResponseWriter, accepted func(media.Submitted)) Measured {
	return w.serve(h, reply, func(e *entry, reply http.ResponseWriter) Measured {
		s, ok := e.opened.(submits)
		if !ok {
			return unrunnable(reply)
		}
		return s.submit(w, g, reply, accepted)
	})
}

func (w *InProcess) SetDirectOuterHeaders(h Handle, outer http.Header) {
	if len(outer) == 0 {
		return
	}
	if e := w.entry(h); e != nil && e.direct != nil {
		e.direct.SetOuterHeaders(outer)
	}
}

func (w *InProcess) serve(h Handle, reply http.ResponseWriter, run func(e *entry, reply http.ResponseWriter) Measured) Measured {
	e, sealed := w.start(h, reply)
	if e == nil {
		return unrunnable(reply)
	}
	var direct *directReply
	switch {
	case sealed != nil:
		reply = sealed
	case e.direct != nil:
		// why: a run in this process has no link to carry the proxy's own reply headers, so it reads them off the
		// writer it is about to write through, as a run over the link reads them off the request.
		e.direct.SetOuterHeaders(reply.Header())
		direct = newDirectReply(e.direct, reply)
		reply = direct
	}
	requests := e.startRequests()
	m := run(e, reply)
	if !m.Deferred {
		if sealed != nil {
			sealed.finish(&m)
		}
		if direct != nil {
			direct.finish(&m)
		}
	}
	requests.take(&m)
	w.ran(h, m)
	return m
}

func unrunnable(reply http.ResponseWriter) Measured {
	apierr.WriteError(reply, apierr.ErrUnavailable)
	return Measured{Measurement: measure.Measurement{Outcome: measure.Failed}, Health: health.Observation{Outcome: health.UpstreamUnavailable}}
}

// unreached answers a run the worker never received. Nothing ran, so it bills nothing and tells no endpoint's health.
func unreached(reply http.ResponseWriter) Measured {
	apierr.WriteError(reply, apierr.ErrUnavailable)
	return Measured{Measurement: measure.Measurement{Outcome: measure.Failed, Unsent: true}, Unsampled: true}
}

func (w *InProcess) Cut(h Handle, reason measure.Cut) {
	if w.endRun(h, reason) {
		return
	}
	w.mu.Lock()
	e := w.opened[h]
	if e == nil {
		w.mu.Unlock()
		return
	}
	if e.phase == waiting {
		e.expire.Stop()
		delete(w.opened, h)
		w.mu.Unlock()
		return
	}
	leave, stopCount := e.leave, e.stopCount
	w.mu.Unlock()
	e.cut(reason)
	if leave != nil && reason != measure.CutByProxy {
		leave()
	}
	if stopCount != nil && reason == measure.CutByProxy {
		stopCount()
	}
}

var ErrShutdown = errors.New("proxy: streams cut at shutdown")

var cutCauses = map[measure.Cut]error{
	measure.CutByClient:   context.Canceled,
	measure.CutByDeadline: context.DeadlineExceeded,
	measure.CutByProxy:    ErrShutdown,
}

type cuts struct {
	run, client   context.Context
	cancel, leave context.CancelCauseFunc
	requests      *requestLog
}

// why: each run has its own log, since a run resumed on another model must not take the model before it for its own.
func (c *cuts) startRequests() *requestLog {
	c.requests = new(requestLog)
	return c.requests
}

func newCuts() cuts {
	c := cuts{requests: new(requestLog)}
	c.run, c.cancel = context.WithCancelCause(context.Background())
	c.client, c.leave = context.WithCancelCause(context.Background())
	return c
}

func (c *cuts) cut(reason measure.Cut, endsWithCaller bool) {
	cause := cutCauses[reason]
	c.leave(cause)
	if reason != measure.CutByClient || endsWithCaller {
		c.cancel(cause)
	}
}

type runStartKey struct{}

func runStartOf(ctx context.Context) time.Time {
	at, _ := ctx.Value(runStartKey{}).(time.Time)
	return at
}
