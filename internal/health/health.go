package health

import (
	"database/sql/driver"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"morse/backend/internal/catalog"
	"morse/backend/internal/enum"
	"morse/backend/internal/podstate"
)

type Key struct {
	Host          string
	UpstreamModel string
	Model         string
	Endpoint      catalog.EndpointID
	Kind          catalog.Kind
}

type Path uint8

const (
	PathStream Path = iota
	PathBuffered
	PathVerbatimStream
	PathVerbatimBuffered
	PathCall
	PathSubmit
	PathJob
	PathCompact
	pathCount
)

var pathNames = enum.Names[Path]{
	PathStream: "stream", PathBuffered: "buffered", PathVerbatimStream: "verbatim_stream", PathVerbatimBuffered: "verbatim_buffered",
	PathCall: "call", PathSubmit: "submit", PathJob: "job", PathCompact: "compact",
}

func (p Path) String() string { return pathNames.String(p) }

func (p Path) MarshalText() ([]byte, error) { return pathNames.MarshalText(p) }

func (p *Path) UnmarshalText(text []byte) error { return pathNames.UnmarshalText(p, text) }

func Paths() []Path { return pathNames.Values() }

type Outcome uint8

const (
	OK Outcome = iota
	ClientError
	UpstreamBusy
	UpstreamError
	UpstreamUnavailable
	Unreachable
	MidstreamBreak
	Unattested
	Retention
	Deadline
	ClientCancel
	Throttled
	Shutdown
	ContentFilter
	UpstreamRefused
	Stalled
	ContextOverflow
	// Malformed is an ok reply that gave its client a tool call it cannot use. No worker reports it: the relay
	// records an Observation that ended OK with Malformed set under it (Recorded), so provider_health counts the
	// malformed-reply rate that routing gate 3 demotes on.
	Malformed
	UpstreamQuota
	PodHandBack
	EndpointGone
	outcomeCount
)

var outcomeNames = enum.Names[Outcome]{
	OK: "ok", ClientError: "client_error", UpstreamBusy: "upstream_busy", UpstreamError: "upstream_error",
	UpstreamUnavailable: "upstream_unavailable", Unreachable: "unreachable", MidstreamBreak: "midstream_break",
	Unattested: "unattested", Retention: "retention", Deadline: "deadline", ClientCancel: "client_cancel",
	Throttled: "throttled", Shutdown: "shutdown", ContentFilter: "content_filter", UpstreamRefused: "upstream_refused",
	Stalled: "stalled", ContextOverflow: "context_overflow",
	Malformed: "malformed", UpstreamQuota: "upstream_quota", PodHandBack: "pod_hand_back",
	EndpointGone: "endpoint_gone",
}

func (o Outcome) String() string { return outcomeNames.String(o) }

func (o Outcome) MarshalText() ([]byte, error) { return outcomeNames.MarshalText(o) }

func (o *Outcome) UnmarshalText(text []byte) error { return outcomeNames.UnmarshalText(o, text) }

func (o Outcome) Value() (driver.Value, error) { return outcomeNames.Value(o) }

func (o *Outcome) Scan(src any) error { return outcomeNames.Scan(o, src) }

func Outcomes() []Outcome { return outcomeNames.Values() }

const (
	MinDecodeTokens  = 200
	MaxDecodeRate    = 2000
	maxBufferedCalls = 10000
)

type Observation struct {
	Path         Path
	Outcome      Outcome
	Duration     time.Duration
	TTFT         time.Duration
	Overhead     time.Duration
	OutputTokens int
	Retries      int
	Hedges       int
	// Malformed marks a reply that ended ok but gave its client a tool call it cannot use: one with no function name,
	// or arguments that are not JSON in a reply that did not stop at its length limit or a content filter to a request
	// that set no stop string, since some hosts cut a call's arguments at the client's stop string.
	// It travels as this flag, not as an outcome, so a relay that names no Malformed outcome still reads the trailer.
	Malformed bool `json:",omitempty"`
	// why: travels as a flag beside UpstreamUnavailable so an older relay reading the trailer still records the refusal.
	QuotaRefused bool `json:",omitempty"`
	// why: travels as a flag beside UpstreamUnavailable for the same reason as QuotaRefused.
	EndpointGone bool               `json:",omitempty"`
	HandedBack   bool               `json:",omitempty"`
	PodPressure  *podstate.Pressure `json:",omitempty"`
	// why: a pod slot that refused a call unsent judged the call's grant or its pod's authorization, not the pod; it
	// travels as a flag beside Unreachable, which fails the call over, and is recorded as a call no host received.
	SlotRefused bool `json:",omitempty"`
	// why: a vendor that refused the request inside a stream, before any reply text, judged the request and not itself,
	// and Morph's 429 service_overloaded after an earlier vendor already refused the request is the same. It travels
	// as a flag beside UpstreamError or UpstreamBusy, which fails the call over, and is recorded as the caller's error.
	RequestRefused bool `json:",omitempty"`
	// why: Morph's router reports backend schema-compilation errors as 429 service_overloaded, indistinguishable from
	// load on a single request. When no earlier vendor refused the request, this travels beside UpstreamBusy so the
	// breaker keeps one customer's bad schema from resting Morph for others while real multi-caller load still opens it.
	SchemaBusy bool `json:",omitempty"`
	// Window is the context window the host stated when it refused the prompt as too long (ContextOverflow), or 0
	// when it stated none.
	Window        int           `json:",omitempty"`
	FailedOver    bool          `json:"-"`
	VendorWait    time.Duration `json:"-"`
	FirstAnswer   time.Duration `json:"-"`
	Thinking      time.Duration `json:"-"`
	WorkerOpen    time.Duration `json:"-"`
	LedgerOpen    time.Duration `json:"-"`
	OpenRoundTrip time.Duration `json:"-"`
	Dispatch      time.Duration `json:"-"`
	WorkerReopen  time.Duration `json:"-"`
	Standing      time.Duration `json:"-"`
	Checks        time.Duration `json:"-"`
	Admission     time.Duration `json:"-"`
	// why: MORS-5338. Auth, Body and OpenWait are the proxy's stopwatch spans of the same names; PreOpen runs from the
	// request to the worker's ask, less the body's upload, which the overhead leaves out too.
	Auth     time.Duration `json:"-"`
	Body     time.Duration `json:"-"`
	OpenWait time.Duration `json:"-"`
	PreOpen  time.Duration `json:"-"`
	// why: MORS-5312. The writer that sends a stream to its caller times these after its first byte: the proxy's own,
	// or on a door-direct reply the worker's, whose Observation alone carries them across the link.
	UpstreamWait time.Duration `json:",omitempty"`
	CallerWait   time.Duration `json:",omitempty"`
	// why: MORS-5350. Only a door open, made in the enclave, times its own processor time, so every other open leaves it
	// 0 and its WorkerOpen less this is the time it waited for a processor.
	WorkerOpenCPU time.Duration `json:"-"`
	BodyBytes     int64         `json:"-"`
	Lease         Lease         `json:"-"`
}

// Recorded is the outcome the observation counts under: its own, or Malformed for an ok reply with an unusable call.
func (o Observation) Recorded() Outcome {
	switch {
	case o.Outcome == OK && o.Malformed:
		return Malformed
	case o.Outcome == UpstreamBusy && o.HandedBack:
		return PodHandBack
	case o.Outcome == UpstreamUnavailable && o.QuotaRefused:
		return UpstreamQuota
	case o.Outcome == UpstreamUnavailable && o.EndpointGone:
		return EndpointGone
	case o.Outcome == Unreachable && o.SlotRefused,
		o.Outcome == UpstreamError && o.RequestRefused,
		o.Outcome == UpstreamBusy && o.RequestRefused:
		return ClientError
	}
	return o.Outcome
}

// Healthy is whether the observation closes its endpoint's streak of failures.
func (o Observation) Healthy() bool { return o.Recorded() == OK }

// TripsBreaker is whether the observation counts as a failure of its endpoint.
func (o Observation) TripsBreaker() bool { return o.Recorded().TripsBreaker() }

type CallEvent struct {
	At      time.Time
	Host    string
	Model   string
	Path    Path
	Outcome Outcome
}

type Recorder struct {
	ultraCalls    []UltraCall
	ultraPressure []UltraPressure
	ultraEfforts  map[ultraEffortKey]*UltraEffort
	mu            sync.Mutex
	meters        map[Key]*Meter
	clock         func() time.Time
}

func NewRecorder() *Recorder { return &Recorder{meters: map[Key]*Meter{}} }

func NewRecorderAt(now func() time.Time) *Recorder {
	return &Recorder{meters: map[Key]*Meter{}, clock: now}
}

func (r *Recorder) Meter(k Key) *Meter {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	m, ok := r.meters[k]
	if !ok {
		m = &Meter{key: k, clock: r.clock, rec: r}
		r.meters[k] = m
	}
	return m
}

type Meter struct {
	key         Key
	rec         *Recorder
	clock       func() time.Time
	recordCalls atomic.Bool
	series      [pathCount][outcomeCount]atomic.Pointer[series]
	mu          sync.Mutex
	refused     map[string]uint64
	calls       []CallEvent
}

func (m *Meter) RecordCalls() {
	if m != nil {
		m.recordCalls.Store(true)
	}
}

// why: a pod slot holds one pod after another, and each pod's calls go under its own host, so a call that ends on a pod
// the slot no longer holds counts against that pod and never against the one there now.
func (m *Meter) ForPod(pod string) *Meter {
	if m == nil || m.rec == nil || pod == "" {
		return m
	}
	k := m.key
	k.Host = PodHost(k.Host, pod)
	p := m.rec.Meter(k)
	if m.recordCalls.Load() {
		p.RecordCalls()
	}
	return p
}

func PodHost(host, pod string) string { return host + "#" + pod }

// Key is the series key the meter flushes under. A nil meter, one no recorder made, has none.
func (m *Meter) Key() (Key, bool) {
	if m == nil {
		return Key{}, false
	}
	return m.key, true
}

type series struct {
	requests                 atomic.Uint64
	duration, ttft, overhead Histogram
	vendorWait               Histogram
	firstAnswer, thinking    Histogram
	workerOpen, ledgerOpen   Histogram
	openRoundTrip, dispatch  Histogram
	workerReopen, standing   Histogram
	checks, admission        Histogram
	auth, body               Histogram
	openWait, preOpen        Histogram
	upstreamWait, callerWait Histogram
	workerOpenCPU            Histogram
	bodyBytes                sizeHistogram
	leases                   leaseCounter
	decodeRate               rateHistogram
	outputTokens             atomic.Uint64
	generationMicros         atomic.Uint64
	retries, hedges          atomic.Uint64
	failedOver               atomic.Uint64
}

func (m *Meter) Observe(o Observation) {
	if m == nil {
		return
	}
	slot := &m.series[o.Path][o.Recorded()]
	s := slot.Load()
	if s == nil {
		slot.CompareAndSwap(nil, new(series))
		s = slot.Load()
	}
	s.requests.Add(1)
	for _, measured := range []struct {
		hist *Histogram
		took time.Duration
	}{{&s.duration, o.Duration}, {&s.ttft, o.TTFT}, {&s.overhead, o.Overhead}, {&s.vendorWait, o.VendorWait},
		{&s.firstAnswer, o.FirstAnswer}, {&s.thinking, o.Thinking},
		{&s.workerOpen, o.WorkerOpen}, {&s.ledgerOpen, o.LedgerOpen}, {&s.openRoundTrip, o.OpenRoundTrip}, {&s.dispatch, o.Dispatch},
		{&s.workerReopen, o.WorkerReopen}, {&s.standing, o.Standing}, {&s.checks, o.Checks}, {&s.admission, o.Admission},
		{&s.auth, o.Auth}, {&s.body, o.Body}, {&s.openWait, o.OpenWait}, {&s.preOpen, o.PreOpen},
		{&s.upstreamWait, o.UpstreamWait}, {&s.callerWait, o.CallerWait}, {&s.workerOpenCPU, o.WorkerOpenCPU}} {
		if measured.took > 0 {
			measured.hist.Record(measured.took)
		}
	}
	if o.BodyBytes > 0 {
		s.bodyBytes.record(o.BodyBytes)
	}
	s.leases.record(o.Lease)
	if decode := o.Duration - o.TTFT; o.OutputTokens >= MinDecodeTokens && o.TTFT > 0 && !Burst(o.OutputTokens, decode) {
		s.outputTokens.Add(uint64(o.OutputTokens))
		s.generationMicros.Add(uint64(decode.Microseconds()))
		s.decodeRate.record(DecodeRate(o.OutputTokens, decode))
	}
	if o.Retries > 0 {
		s.retries.Add(uint64(o.Retries))
	}
	if o.Hedges > 0 {
		s.hedges.Add(uint64(o.Hedges))
	}
	if o.FailedOver {
		s.failedOver.Add(1)
	}
	if m.recordCalls.Load() {
		at := time.Now()
		if m.clock != nil {
			at = m.clock()
		}
		event := CallEvent{At: at, Host: m.key.Host, Model: m.key.Model, Path: o.Path, Outcome: o.Recorded()}
		m.mu.Lock()
		if len(m.calls) >= maxBufferedCalls {
			copy(m.calls, m.calls[1:])
			m.calls[len(m.calls)-1] = event
		} else {
			m.calls = append(m.calls, event)
		}
		m.mu.Unlock()
	}
}

func (m *Meter) Refused(why string) {
	if m == nil || !slices.Contains(ResultRefusals, why) {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.refused == nil {
		m.refused = map[string]uint64{}
	}
	m.refused[why]++
}

type RefusedRow struct {
	Key
	Why string
	N   uint64
}

func (r *Recorder) DrainRefused() []RefusedRow {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var rows []RefusedRow
	for _, m := range r.meters {
		m.mu.Lock()
		for why, n := range m.refused {
			rows = append(rows, RefusedRow{Key: m.key, Why: why, N: n})
		}
		m.refused = nil
		m.mu.Unlock()
	}
	return rows
}

func (r *Recorder) DrainCalls() []CallEvent {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var rows []CallEvent
	for _, m := range r.meters {
		m.mu.Lock()
		rows = append(rows, m.calls...)
		m.calls = nil
		m.mu.Unlock()
	}
	return rows
}

// DecodeRate is a reply's decode speed in whole tokens a second, rounded down, so a rate reaches a floor only when it
// truly does.
func DecodeRate(tokens int, decode time.Duration) int {
	return int(int64(tokens) * int64(time.Second) / int64(decode))
}

func Burst(tokens int, decode time.Duration) bool {
	return tokens > int(decode/(time.Second/MaxDecodeRate))
}

type Row struct {
	Key
	Path                     Path
	Outcome                  Outcome
	Requests                 uint64
	Duration, TTFT, Overhead Counts
	// DecodeRate counts the replies that decoded at each whole rate, so a median rate can be read back.
	DecodeRate       Rates
	OutputTokens     uint64
	GenerationMicros uint64
	Retries, Hedges  uint64
	FailedOver       uint64
	VendorWait       Counts
	FirstAnswer      Counts
	Thinking         Counts
	WorkerOpen       Counts
	LedgerOpen       Counts
	OpenRoundTrip    Counts
	Dispatch         Counts
	WorkerReopen     Counts
	Standing         Counts
	Checks           Counts
	Admission        Counts
	Auth             Counts
	Body             Counts
	OpenWait         Counts
	PreOpen          Counts
	UpstreamWait     Counts
	CallerWait       Counts
	WorkerOpenCPU    Counts
	BodyBytes        Sizes
	Leases           LeaseCounts
}

func (r Row) empty() bool {
	return r.Requests == 0 && len(r.Duration) == 0 && len(r.TTFT) == 0 && len(r.Overhead) == 0 && len(r.DecodeRate) == 0 &&
		r.OutputTokens == 0 && r.GenerationMicros == 0 && r.Retries == 0 && r.Hedges == 0 && r.FailedOver == 0 && len(r.VendorWait) == 0 &&
		len(r.FirstAnswer) == 0 && len(r.Thinking) == 0 &&
		len(r.WorkerOpen) == 0 && len(r.LedgerOpen) == 0 && len(r.OpenRoundTrip) == 0 && len(r.Dispatch) == 0 &&
		len(r.WorkerReopen) == 0 && len(r.Standing) == 0 && len(r.Checks) == 0 && len(r.Admission) == 0 &&
		len(r.Auth) == 0 && len(r.Body) == 0 && len(r.OpenWait) == 0 && len(r.PreOpen) == 0 &&
		len(r.UpstreamWait) == 0 && len(r.CallerWait) == 0 && len(r.WorkerOpenCPU) == 0 && len(r.BodyBytes) == 0 && len(r.Leases) == 0
}

type Batch []Row

func (r *Recorder) Drain() Batch {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var batch Batch
	for _, m := range r.meters {
		for _, p := range Paths() {
			for _, o := range Outcomes() {
				s := m.series[p][o].Load()
				if s == nil {
					continue
				}
				row := Row{
					Key: m.key, Path: p, Outcome: o, Requests: s.requests.Swap(0),
					Duration: s.duration.Drain(), TTFT: s.ttft.Drain(), Overhead: s.overhead.Drain(), DecodeRate: s.decodeRate.drain(),
					OutputTokens: s.outputTokens.Swap(0), GenerationMicros: s.generationMicros.Swap(0), Retries: s.retries.Swap(0), Hedges: s.hedges.Swap(0),
					FailedOver: s.failedOver.Swap(0), VendorWait: s.vendorWait.Drain(), FirstAnswer: s.firstAnswer.Drain(), Thinking: s.thinking.Drain(),
					WorkerOpen: s.workerOpen.Drain(), LedgerOpen: s.ledgerOpen.Drain(), OpenRoundTrip: s.openRoundTrip.Drain(), Dispatch: s.dispatch.Drain(),
					WorkerReopen: s.workerReopen.Drain(), Standing: s.standing.Drain(), Checks: s.checks.Drain(), Admission: s.admission.Drain(),
					Auth: s.auth.Drain(), Body: s.body.Drain(), OpenWait: s.openWait.Drain(), PreOpen: s.preOpen.Drain(),
					UpstreamWait: s.upstreamWait.Drain(), CallerWait: s.callerWait.Drain(), WorkerOpenCPU: s.workerOpenCPU.Drain(), BodyBytes: s.bodyBytes.drain(), Leases: s.leases.drain(),
				}
				if !row.empty() {
					batch = append(batch, row)
				}
			}
		}
	}
	return batch
}
