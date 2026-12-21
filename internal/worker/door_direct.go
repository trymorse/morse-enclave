package worker

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/billing/measure"
	"morse/backend/internal/catalog"
	"morse/backend/internal/health"
	"morse/backend/internal/seal"
)

const (
	headerDirect        = "Worker-Direct"
	headerDirectRefusal = "Worker-Direct-Refusal"
	headerOuterPrefix   = "Worker-Outer-"
)

type DoorOpening struct {
	Method           string
	Path             string
	Query            string
	Header           http.Header
	Body             []byte
	CallerHost       string
	VeilHead         json.RawMessage
	VeilPartition    string
	ClipKey          string
	PhalaE2EEV21     bool
	KeySettings      bool
	UltraPodSettings bool
	Ultra1214Cutover bool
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

// why: the relay host sits outside the enclave, so only allowlisted proxy reply headers may pass onto the direct writer.
func (s *DirectSink) SetOuterHeaders(outer http.Header) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.wrote {
		return
	}
	for name, values := range outer {
		key := http.CanonicalHeaderKey(name)
		if seal.AllowedRelayReplyHeader(key) && len(values) > 0 {
			s.hdr[key] = slices.Clone(values)
		}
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
		if s.stall > 0 {
			_ = rc.SetWriteDeadline(time.Time{})
		}
	} else if s.writeErr == nil {
		s.writeErr = err
	}
	return n, err
}

func (s *DirectSink) noteRefusal(refusal apierr.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed && s.status == 0 && refusal.Status >= http.StatusInternalServerError {
		s.code = listedFailureCode(refusal.Code)
	}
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
	waits     health.StreamWaits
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
	began := d.waits.Begin()
	n, err := d.sink.write(d.inner, p)
	d.notifyOuter()
	d.waits.End(began, n > 0)
	return n, err
}

func (d *directReply) NoteRefusal(refusal apierr.Error) { d.sink.noteRefusal(refusal) }

func (d *directReply) FlushError() error {
	began := d.waits.Begin()
	err := d.sink.flush()
	d.waits.End(began, false)
	return err
}

func (d *directReply) finish(m *Measured) {
	status, code := d.sink.finishStatus()
	d.sink.MarkComplete()
	d.notifyOuter()
	m.SealedStatusClass = status / 100
	m.Health.UpstreamWait, m.Health.CallerWait = d.waits.Upstream, d.waits.Caller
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

// why: the proxy compares what the door opened with the hop it chose before serving that handle; the Veil is named by
// settings alone, since the partition the enclave cache keys on is the door's and never the proxy's.
type DoorOpened struct {
	VeilEnabled      bool         `json:"veil_enabled,omitempty"`
	VeilFloor        bool         `json:"veil_floor,omitempty"`
	VeilPartition    bool         `json:"veil_partition,omitempty"`
	KeyFloor         catalog.Tier `json:"key_floor,omitempty"`
	KeySettings      bool         `json:"key_settings,omitempty"`
	PhalaE2EEV21     bool         `json:"phala_e2ee_v21,omitempty"`
	UltraPodSettings bool         `json:"ultra_pod_settings,omitempty"`
	Ultra1214Cutover bool         `json:"ultra_1214_cutover,omitempty"`
	// why: a key with settings off reopens only a chat that sets one, and pod sampling differs only when the chat sets
	// a catalog.Sampling parameter an UltraPod route of the model takes.
	SetsSettings       bool `json:"sets_settings,omitempty"`
	PodSamplingChecked bool `json:"pod_sampling_checked,omitempty"`
	PodSamplingDiffers bool `json:"pod_sampling_differs,omitempty"`
	Ultra1214Checked   bool `json:"ultra_1214_checked,omitempty"`
	Ultra1214Differs   bool `json:"ultra_1214_differs,omitempty"`
}

// why: the proxy runs the Veil for every key caller and holds every key to at least the anon tier, so the door opens
// with both, and a chat asking for the Veil is veiled in the enclave rather than refused and opened again. Its 2.1,
// key and Ultra pod settings are the relay's last word, and the proxy reopens any chat opened under another.
func (w *InProcess) OpenDoor(ctx context.Context, o DoorOpening, sink *DirectSink) (SealedAdmission, DoorOpened, error) {
	opening := Opening{
		Method: o.Method, Path: o.Path, Query: o.Query, Header: ContentHeaders(o.Header),
		Body: bytes.NewReader(o.Body), rawBody: o.Body,
		KeyCaller: true, KeyFloor: catalog.Anon, KeySettings: o.KeySettings, CallerHost: o.CallerHost,
		PrivacyVeil: VeilOpening{Enabled: true}, PhalaE2EEV21: o.PhalaE2EEV21, UltraPodSettings: o.UltraPodSettings, Ultra1214Cutover: o.Ultra1214Cutover,
		veilHead: o.VeilHead, veilPartition: o.VeilPartition, clipKey: o.ClipKey,
	}
	// why: the summary the proxy compares with its own hop is read from the opening itself, so the two cannot drift.
	opened := DoorOpened{
		KeyFloor: opening.KeyFloor, KeySettings: opening.KeySettings,
		VeilEnabled: opening.PrivacyVeil.Enabled, VeilFloor: opening.PrivacyVeil.Floor,
		VeilPartition: opening.veilPartition != "", PhalaE2EEV21: opening.PhalaE2EEV21,
		UltraPodSettings: opening.UltraPodSettings, Ultra1214Cutover: opening.Ultra1214Cutover,
		PodSamplingChecked: true, Ultra1214Checked: true,
	}
	target := o.Path
	if o.Query != "" {
		target += "?" + o.Query
	}
	pattern, parsed, ok := sealedRoute(o.Method, target)
	if !ok {
		return SealedAdmission{}, opened, DoorRefusal{Status: ErrSealedInvalid.Status, Body: ErrSealedInvalid.Envelope()}
	}
	if limit, capped := SealedBodyCaps[pattern]; capped && len(o.Body) > limit {
		return SealedAdmission{}, opened, DoorRefusal{Status: apierr.ErrRequestTooLarge.Status, Body: apierr.ErrRequestTooLarge.Envelope()}
	}
	reopen := &sealedReopen{
		pattern: pattern, method: o.Method, path: parsed.Path, query: parsed.RawQuery,
		header: opening.Header, body: o.Body, veilHead: o.VeilHead, veilPartition: o.VeilPartition,
		clipKey: o.ClipKey, direct: sink,
	}
	opening.Path, opening.Query, opening.reopen, opening.direct = parsed.Path, parsed.RawQuery, reopen, sink
	admitted, err := w.Open(ctx, opening)
	if err != nil {
		refusal := refusalWire(contentRefusal(err))
		reopenHandle := w.keepReopen(reopen)
		return SealedAdmission{}, opened, DoorRefusal{Status: refusal.Status, Body: refusal.Envelope(), ReopenHandle: reopenHandle}
	}
	opened.SetsSettings, opened.PodSamplingDiffers, opened.Ultra1214Differs = w.doorChatSettings(admitted.Handle())
	return SealedAdmission{Pattern: pattern, Admission: admitted}, opened, nil
}

func (w *InProcess) doorChatSettings(h Handle) (setsSettings, podSamplingDiffers, ultra1214Differs bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	e := w.opened[h]
	if e == nil {
		return false, false, false
	}
	switch c := e.opened.(type) {
	case *openedChat:
		return c.setsSettings, c.podSamplingDiffers, c.ultra1214Differs
	case *openedTokenCount:
		return false, false, c.ultra1214Differs
	default:
		return false, false, false
	}
}

type doorHandoffWire struct {
	Admission     json.RawMessage `json:"admission,omitempty"`
	Opened        DoorOpened      `json:"opened,omitzero"`
	RefusalStatus int             `json:"refusal_status,omitempty"`
	RefusalBody   json.RawMessage `json:"refusal_body,omitempty"`
	ReopenHandle  Handle          `json:"reopen_handle,omitzero"`
	OpenWorkUS    int64           `json:"open_work_us,omitempty"`
	OpenCPUUS     int64           `json:"open_cpu_us,omitempty"`
	BodyBytes     int64           `json:"body_bytes,omitempty"`
}

// why: MORS-5350. A door from before the release that sends CPU and Bytes leaves them 0, which records nothing.
type DoorOpenTook struct {
	Work, CPU time.Duration
	Bytes     int64
}

func MarshalDoorHandoff(admitted SealedAdmission, opened DoorOpened, openErr error, took DoorOpenTook) ([]byte, error) {
	wire := doorHandoffWire{Opened: opened, OpenWorkUS: took.Work.Microseconds(), OpenCPUUS: took.CPU.Microseconds(), BodyBytes: took.Bytes}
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

func UnmarshalDoorHandoff(data []byte) (SealedAdmission, DoorOpened, *DoorRefusal, DoorOpenTook, error) {
	var wire doorHandoffWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return SealedAdmission{}, DoorOpened{}, nil, DoorOpenTook{}, ErrSealedInvalid
	}
	took := DoorOpenTook{Work: time.Duration(wire.OpenWorkUS) * time.Microsecond, CPU: time.Duration(wire.OpenCPUUS) * time.Microsecond, Bytes: wire.BodyBytes}
	if wire.RefusalStatus != 0 {
		return SealedAdmission{}, wire.Opened, &DoorRefusal{
			Status:       wire.RefusalStatus,
			Body:         wire.RefusalBody,
			ReopenHandle: wire.ReopenHandle,
		}, took, nil
	}
	if len(wire.Admission) == 0 {
		return SealedAdmission{}, wire.Opened, nil, took, ErrSealedInvalid
	}
	admitted, err := admissionOf(wire.Admission)
	if err != nil {
		return SealedAdmission{}, wire.Opened, nil, took, ErrSealedInvalid
	}
	return admitted, wire.Opened, nil, took, nil
}

// why: the worker runs where no app metadata header's name may appear, so the proxy names each reply header it wants set
// on the door's writer and the link carries that name after the prefix, every value of it.
func outerWire(h http.Header) http.Header {
	out := http.Header{}
	for name, values := range h {
		if len(values) > 0 {
			out[headerOuterPrefix+name] = slices.Clone(values)
		}
	}
	return out
}

func namedOuter(h http.Header) http.Header {
	out := http.Header{}
	for name, values := range h {
		if public, ok := strings.CutPrefix(name, headerOuterPrefix); ok && public != "" && len(values) > 0 {
			out[public] = slices.Clone(values)
		}
	}
	return out
}

func setDirectServed(h http.Header) { h.Set(seal.DoorDirectServed, "1") }
