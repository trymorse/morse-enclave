package worker

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/billing/measure"
	"morse/backend/internal/health"
	"morse/backend/internal/seal"
)

const (
	headerDirect        = "Worker-Direct"
	headerDirectRefusal = "Worker-Direct-Refusal"
	headerOuterOrigin   = "Worker-Outer-Origin"
	headerOuterVary     = "Worker-Outer-Vary"
)

type DoorOpening struct {
	Method        string
	Path          string
	Query         string
	Header        http.Header
	Body          []byte
	CallerHost    string
	VeilHead      json.RawMessage
	VeilPartition string
	ClipKey       string
}

type DoorRefusal struct {
	Status       int
	Body         []byte
	ReopenHandle Handle
}

func (DoorRefusal) Error() string { return "worker: refused a direct door request" }

type DirectSink struct {
	mu        sync.Mutex
	w         http.ResponseWriter
	stall     time.Duration
	closed    bool
	wrote     bool
	completed bool
	status    int
	code      string
	writeErr  error
	hdr       http.Header
	handle    atomic.Uint64
}

func (s *DirectSink) setHandle(h Handle) { s.handle.Store(h.id) }

func (s *DirectSink) Handle() Handle { return Handle{id: s.handle.Load()} }

func NewDirectSink(w http.ResponseWriter, stall time.Duration) *DirectSink {
	return &DirectSink{w: w, stall: stall, hdr: http.Header{}}
}

func (s *DirectSink) SetOuterHeaders(origin, vary string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.wrote {
		return
	}
	if origin != "" {
		s.hdr.Set("Access-Control-Allow-Origin", origin)
	}
	if vary != "" {
		s.hdr.Set("Vary", vary)
	}
}

func (s *DirectSink) Close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
}

func (s *DirectSink) MarkComplete() {
	s.mu.Lock()
	s.completed = true
	s.mu.Unlock()
}

func (s *DirectSink) State() (wrote, completed bool, writeErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.wrote, s.completed, s.writeErr
}

func (s *DirectSink) writeHeader(inner http.Header, code int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.status != 0 || code < http.StatusOK {
		return false
	}
	dst := s.w.Header()
	for name, values := range s.hdr {
		dst[name] = slices.Clone(values)
	}
	for name, values := range inner {
		dst[http.CanonicalHeaderKey(name)] = slices.Clone(values)
	}
	if dst.Get("Cache-Control") == "" {
		dst.Set("Cache-Control", "no-store")
	}
	if dst.Get("Strict-Transport-Security") == "" {
		dst.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
	}
	s.status = code
	s.wrote = true
	s.w.WriteHeader(code)
	return true
}

func (s *DirectSink) write(inner http.Header, p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, context.Canceled
	}
	if s.status == 0 {
		dst := s.w.Header()
		for name, values := range s.hdr {
			dst[name] = slices.Clone(values)
		}
		for name, values := range inner {
			dst[http.CanonicalHeaderKey(name)] = slices.Clone(values)
		}
		if dst.Get("Cache-Control") == "" {
			dst.Set("Cache-Control", "no-store")
		}
		if dst.Get("Strict-Transport-Security") == "" {
			dst.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		s.status = http.StatusOK
		s.wrote = true
		s.w.WriteHeader(http.StatusOK)
	}
	if s.status >= http.StatusInternalServerError && s.code == "" {
		s.code = sealedFailureCode(p)
	}
	rc := http.NewResponseController(s.w)
	if s.stall > 0 {
		_ = rc.SetWriteDeadline(time.Now().Add(s.stall))
	}
	n, err := s.w.Write(p)
	if err == nil {
		_ = rc.Flush()
	} else if s.writeErr == nil {
		s.writeErr = err
	}
	return n, err
}

func (s *DirectSink) flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return context.Canceled
	}
	err := http.NewResponseController(s.w).Flush()
	if err != nil && !errors.Is(err, http.ErrNotSupported) && s.writeErr == nil {
		s.writeErr = err
	}
	return err
}

func (s *DirectSink) finishStatus() (int, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed && s.status == 0 {
		dst := s.w.Header()
		for name, values := range s.hdr {
			dst[name] = slices.Clone(values)
		}
		if dst.Get("Cache-Control") == "" {
			dst.Set("Cache-Control", "no-store")
		}
		if dst.Get("Strict-Transport-Security") == "" {
			dst.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		s.status = http.StatusOK
		s.wrote = true
		s.w.WriteHeader(http.StatusOK)
	}
	return s.status, s.code
}

type directReply struct {
	sink      *DirectSink
	outer     http.ResponseWriter
	inner     http.Header
	outerSent bool
}

func newDirectReply(sink *DirectSink, outer http.ResponseWriter) *directReply {
	return &directReply{sink: sink, outer: outer, inner: http.Header{}}
}

func (d *directReply) Header() http.Header { return d.inner }

func (d *directReply) notifyOuter() {
	if d.outerSent {
		return
	}
	d.outerSent = true
	d.outer.Header().Set(headerDirect, "1")
	d.outer.WriteHeader(http.StatusOK)
	_ = http.NewResponseController(d.outer).Flush()
}

func (d *directReply) WriteHeader(code int) {
	if code < http.StatusOK {
		return
	}
	d.sink.writeHeader(d.inner, code)
	d.notifyOuter()
}

func (d *directReply) Write(p []byte) (int, error) {
	n, err := d.sink.write(d.inner, p)
	d.notifyOuter()
	return n, err
}

func (d *directReply) FlushError() error { return d.sink.flush() }

func (d *directReply) finish(m *Measured) {
	status, code := d.sink.finishStatus()
	d.sink.MarkComplete()
	d.notifyOuter()
	m.SealedStatusClass = status / 100
	if status >= http.StatusInternalServerError {
		m.SealedStatus, m.SealedCode = status, cmp.Or(code, sealedCodeOther)
	}
	m.Refusal = measure.NoRefusal
	if m.Health.Outcome == health.ContentFilter {
		m.Health.Outcome = health.ClientError
	}
	if m.ResultRefused == health.RefusedContentRejected {
		m.ResultRefused = ""
	}
}

func (w *InProcess) OpenDoor(ctx context.Context, o DoorOpening, sink *DirectSink) (SealedAdmission, error) {
	target := o.Path
	if o.Query != "" {
		target += "?" + o.Query
	}
	pattern, parsed, ok := sealedRoute(o.Method, target)
	if !ok {
		return SealedAdmission{}, DoorRefusal{Status: ErrSealedInvalid.Status, Body: ErrSealedInvalid.Envelope()}
	}
	if limit, capped := SealedBodyCaps[pattern]; capped && len(o.Body) > limit {
		return SealedAdmission{}, DoorRefusal{Status: apierr.ErrRequestTooLarge.Status, Body: apierr.ErrRequestTooLarge.Envelope()}
	}
	contentHdr := ContentHeaders(o.Header)
	reopen := &sealedReopen{
		pattern: pattern, method: o.Method, path: parsed.Path, query: parsed.RawQuery,
		header: contentHdr, body: o.Body, veilHead: o.VeilHead, veilPartition: o.VeilPartition,
		clipKey: o.ClipKey, direct: sink,
	}
	admitted, err := w.Open(ctx, Opening{
		Method: o.Method, Path: parsed.Path, Query: parsed.RawQuery, Header: contentHdr,
		Body: bytes.NewReader(o.Body), rawBody: o.Body, reopen: reopen, direct: sink,
		KeyCaller: true, KeyFloor: 0, KeySettings: false, CallerHost: o.CallerHost,
		PrivacyVeil: VeilOpening{}, PhalaE2EEV21: true,
		veilHead: o.VeilHead, veilPartition: o.VeilPartition, clipKey: o.ClipKey,
	})
	if err != nil {
		refusal := refusalWire(contentRefusal(err))
		reopenHandle := w.keepReopen(reopen)
		return SealedAdmission{}, DoorRefusal{Status: refusal.Status, Body: refusal.Envelope(), ReopenHandle: reopenHandle}
	}
	return SealedAdmission{Pattern: pattern, Admission: admitted}, nil
}

type doorHandoffWire struct {
	Admission     json.RawMessage `json:"admission,omitempty"`
	RefusalStatus int             `json:"refusal_status,omitempty"`
	RefusalBody   json.RawMessage `json:"refusal_body,omitempty"`
	ReopenHandle  Handle          `json:"reopen_handle,omitzero"`
	OpenWorkUS    int64           `json:"open_work_us,omitempty"`
}

func MarshalDoorHandoff(admitted SealedAdmission, openErr error, work time.Duration) ([]byte, error) {
	wire := doorHandoffWire{OpenWorkUS: work.Microseconds()}
	if openErr != nil {
		refused, ok := errors.AsType[DoorRefusal](openErr)
		if !ok {
			r := refusalWire(contentRefusal(openErr))
			refused = DoorRefusal{Status: r.Status, Body: r.Envelope()}
		}
		wire.RefusalStatus = refused.Status
		wire.RefusalBody = refused.Body
		wire.ReopenHandle = refused.ReopenHandle
		return json.Marshal(wire)
	}
	admBytes, err := admissionWire(admitted.Admission, admitted.Pattern)
	if err != nil {
		return nil, err
	}
	wire.Admission = admBytes
	return json.Marshal(wire)
}

func UnmarshalDoorHandoff(data []byte) (SealedAdmission, *DoorRefusal, time.Duration, error) {
	var wire doorHandoffWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return SealedAdmission{}, nil, 0, ErrSealedInvalid
	}
	work := time.Duration(wire.OpenWorkUS) * time.Microsecond
	if wire.RefusalStatus != 0 {
		return SealedAdmission{}, &DoorRefusal{
			Status:       wire.RefusalStatus,
			Body:         wire.RefusalBody,
			ReopenHandle: wire.ReopenHandle,
		}, work, nil
	}
	if len(wire.Admission) == 0 {
		return SealedAdmission{}, nil, work, ErrSealedInvalid
	}
	admitted, err := admissionOf(wire.Admission)
	if err != nil {
		return SealedAdmission{}, nil, work, ErrSealedInvalid
	}
	return admitted, nil, work, nil
}

// why: keeps direct-handoff headers out of any untrusted header copy.
func outerDirectHeaders(h http.Header) (origin, vary string) {
	return h.Get("Access-Control-Allow-Origin"), h.Get("Vary")
}

func setDirectServed(h http.Header) { h.Set(seal.DoorDirectServed, "1") }
