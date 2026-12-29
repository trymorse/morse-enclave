package worker

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"morse/backend/internal/chat"
	"morse/backend/internal/e2ee"
)

type relayWriter struct {
	mu          sync.Mutex
	ctx         context.Context
	w           http.ResponseWriter
	rc          *http.ResponseController
	pad         bool
	lead        []byte
	keepalive   time.Duration
	eventStream bool
	atLineStart bool
	written     int
	err         error
	// afterCut, on a reply sealed whole, takes a caller that left, by its context or a write that failed, as
	// no reason to stop the relay: each write after is dropped and answered as written, so the relay reads on
	// to the router's usage. err keeps why the caller left, which ends the request as its cut.
	afterCut      *afterCut
	firstWrite    func()
	reset         chan struct{}
	stopKeepAlive func()
}

func (rw *relayWriter) begin(head chat.Relayed) io.Writer {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	h := rw.w.Header()
	rw.eventStream = strings.HasPrefix(strings.ToLower(head.ContentType), eventStreamType)
	if head.ContentType != "" {
		h.Set("Content-Type", head.ContentType)
	}
	if rw.eventStream {
		setEventStreamHeaders(h)
	}
	for _, header := range head.Headers {
		h.Set(header.Name, header.Value)
	}
	rw.w.WriteHeader(http.StatusOK)
	rw.atLineStart = true
	if !rw.eventStream {
		rw.lead = nil
	}
	return rw
}

func (rw *relayWriter) startKeepAliveLocked() {
	done := make(chan struct{})
	stopped := make(chan struct{})
	reset := make(chan struct{}, 1)
	rw.reset = reset
	every := rw.keepalive
	ctx := rw.ctx
	go func() {
		defer close(stopped)
		timer := time.NewTimer(every)
		defer timer.Stop()
		for {
			select {
			case <-reset:
				timer.Reset(every)
			case <-timer.C:
				rw.writeKeepalive()
				timer.Reset(every)
			case <-done:
				return
			case <-ctx.Done():
				return
			}
		}
	}()
	rw.stopKeepAlive = func() {
		close(done)
		<-stopped
	}
}

func (rw *relayWriter) stop() {
	rw.mu.Lock()
	stop := rw.stopKeepAlive
	rw.stopKeepAlive = nil
	rw.reset = nil
	rw.mu.Unlock()
	if stop != nil {
		stop()
	}
}

func (rw *relayWriter) writeKeepalive() {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	if rw.err != nil || rw.written == 0 || !rw.atLineStart {
		return
	}
	// why: issue #4639: released receipt verifiers strip single-newline : wm-pad lines, never : keepalive.
	if _, rw.err = rw.w.Write(e2ee.PadComment(filler())); rw.err == nil {
		rw.err = rw.rc.Flush()
	}
}

func (rw *relayWriter) Write(p []byte) (int, error) {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	if rw.afterCut != nil {
		if left := rw.afterCut.gone(); left != nil {
			if rw.err == nil {
				rw.err = left
			}
			return len(p), nil
		}
	}
	if rw.err != nil {
		return 0, rw.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if rw.firstWrite != nil {
		rw.firstWrite()
		rw.firstWrite = nil
	}
	if len(rw.lead) > 0 {
		if _, rw.err = rw.w.Write(rw.lead); rw.err != nil {
			return 0, rw.err
		}
		rw.lead = nil
	}
	if rw.pad && rw.eventStream && rw.atLineStart {
		if _, rw.err = rw.w.Write(e2ee.PadComment(filler())); rw.err != nil {
			return 0, rw.err
		}
	}
	n, err := rw.w.Write(p)
	rw.err = err
	if err == nil {
		rw.atLineStart = p[len(p)-1] == '\n'
		rw.err = rw.rc.Flush()
	}
	if rw.err == nil {
		rw.written += n
		if rw.stopKeepAlive == nil && rw.pad && rw.eventStream && rw.keepalive > 0 && rw.ctx != nil {
			rw.startKeepAliveLocked()
		}
		if rw.reset != nil {
			select {
			case rw.reset <- struct{}{}:
			default:
			}
		}
	} else if rw.afterCut != nil {
		rw.afterCut.leave(rw.err)
		return len(p), nil
	}
	return n, rw.err
}
