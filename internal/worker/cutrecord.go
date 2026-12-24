package worker

import (
	"sync"
	"time"

	"morse/backend/internal/billing/measure"
	"morse/backend/internal/chat"
	"morse/backend/internal/upstream"
)

type CutStep uint8

const (
	CutTriggered CutStep = iota
	CutByWorker
	CutTransportEnded
	CutGraceStarted
	CutGraceEnded
	CutRunEnded
)

func (s CutStep) String() string {
	return [...]string{"triggered", "worker_cut", "transport_ended", "grace_started", "grace_ended", "run_ended"}[s]
}

// why: a live check that a stopped chat's vendor request ends reads a chat's cut from the served dev worker's log, so
// an event names no prompt, reply, account or vendor host.
type CutEvent struct {
	Call   uint64
	Model  string
	Seal   string
	Step   CutStep
	Reason string
	Open   int
	Sent   int
	Since  time.Duration
}

var cutReasons = map[measure.Cut]string{measure.CutByClient: "client", measure.CutByDeadline: "deadline", measure.CutByProxy: "proxy"}

type cutRecord struct {
	emit  func(CutEvent)
	watch *upstream.Watch
	model string
	seal  string

	mu       sync.Mutex
	call     uint64
	at       time.Time
	cutSent  bool
	finished bool
}

func newCutRecord(emit func(CutEvent), model string, p protocol) *cutRecord {
	if emit == nil {
		return nil
	}
	seal := "none"
	_, enveloped := p.params.(chat.Enveloped)
	switch {
	case enveloped, p.scheme != nil && p.scheme.SealsBody:
		seal = "body"
	case p.scheme != nil:
		seal = "fields"
	}
	return &cutRecord{emit: emit, watch: &upstream.Watch{}, model: model, seal: seal}
}

func (r *cutRecord) kept(h Handle) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.call = h.id
}

func (r *cutRecord) trigger(reason string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if !r.at.IsZero() || r.finished {
		r.mu.Unlock()
		return
	}
	r.at = time.Now()
	call := r.call
	r.mu.Unlock()
	open, sent := r.watch.Open()
	r.emit(CutEvent{Call: call, Model: r.model, Seal: r.seal, Step: CutTriggered, Reason: reason, Open: open, Sent: sent})
	r.watch.OnIdle(func() { r.step(CutTransportEnded, "") })
}

func (r *cutRecord) cut(reason string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.cutSent || r.finished {
		r.mu.Unlock()
		return
	}
	r.cutSent = true
	r.mu.Unlock()
	r.step(CutByWorker, reason)
}

func (r *cutRecord) step(s CutStep, reason string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.at.IsZero() {
		r.mu.Unlock()
		return
	}
	call, since := r.call, time.Since(r.at)
	r.mu.Unlock()
	r.emit(CutEvent{Call: call, Model: r.model, Seal: r.seal, Step: s, Reason: reason, Since: since})
}

func (r *cutRecord) finish() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.finished = true
	r.mu.Unlock()
	r.step(CutRunEnded, "")
}
