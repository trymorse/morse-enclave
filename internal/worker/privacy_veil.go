package worker

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/billing/measure"
	"morse/backend/internal/chat"
	"morse/backend/internal/enum"
	"morse/backend/internal/privacyveil"
)

const (
	// HeaderPrivacyVeil tells the client, inside the seal, that its chat was veiled: "applied", and the kinds of part
	// sent as written.
	HeaderPrivacyVeil = "X-Privacy-Veil"
	privacyVeilField  = "privacy_veil"
)

// PrivacyVeil is the worker's side of the Privacy Veil: the filter that finds the details, the cache of where it found
// them, and the limits a scan runs under. A worker with none serves no Veil, and refuses every chat that asks for it.
type PrivacyVeil struct {
	Filter privacyveil.Filter
	Cache  *privacyveil.Cache
	// MaxBytes is the most uncached text one chat may send the filter, Deadline how long its scan may take, and InFlight
	// the most uncached text the worker scans at once: a scan that would pass it is refused at once, never queued.
	MaxBytes    int
	Deadline    time.Duration
	InFlight    int
	FilterCalls int

	lanesOnce sync.Once
	lanes     *privacyveil.Lanes
	replyLane chan struct{}
	replies   sync.WaitGroup

	mu         sync.Mutex
	scanning   int
	scanned    int
	failures   map[VeilFailed]int
	heldIn     map[string]int
	unknown    int
	backlog    int
	replyScans ReplyScans
}

const (
	defaultVeilMaxBytes = 256 << 10
	defaultVeilDeadline = 45 * time.Second
	defaultVeilInFlight = 512 << 10
	// why: Tinfoil's filter runs four inference processes; eight calls at once took each about four times as long as
	// four did.
	DefaultVeilFilterCalls = 4
	veilReplyBacklog       = 1 << 20
)

func (p *PrivacyVeil) filterLanes() (*privacyveil.Lanes, chan struct{}) {
	p.lanesOnce.Do(func() {
		p.lanes = privacyveil.NewLanes(cmp.Or(p.FilterCalls, DefaultVeilFilterCalls))
		p.replyLane = make(chan struct{}, 1)
	})
	return p.lanes, p.replyLane
}

func (p *PrivacyVeil) maxBytes() int {
	if p.MaxBytes > 0 {
		return p.MaxBytes
	}
	return defaultVeilMaxBytes
}

func (p *PrivacyVeil) deadline() time.Duration {
	if p.Deadline > 0 {
		return p.Deadline
	}
	return defaultVeilDeadline
}

// admit takes n bytes of the in-flight budget, or refuses when they would pass it.
func (p *PrivacyVeil) admit(n int) (release func(), ok bool) {
	limit := p.InFlight
	if limit <= 0 {
		limit = defaultVeilInFlight
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.scanning > 0 && p.scanning+n > limit {
		return nil, false
	}
	p.scanning += n
	return func() {
		p.mu.Lock()
		p.scanning -= n
		p.mu.Unlock()
	}, true
}

func (p *PrivacyVeil) recordScan() {
	p.mu.Lock()
	p.scanned++
	p.mu.Unlock()
}

func (p *PrivacyVeil) Scanned() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := p.scanned
	p.scanned = 0
	return n
}

func (p *PrivacyVeil) failed(f VeilFailed) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failures == nil {
		p.failures = map[VeilFailed]int{}
	}
	p.failures[f]++
}

func (p *PrivacyVeil) selfCheckIn(field string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.heldIn == nil {
		p.heldIn = map[string]int{}
	}
	p.heldIn[field]++
}

func (p *PrivacyVeil) SelfChecks() map[string]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	counts := p.heldIn
	p.heldIn = nil
	return counts
}

// Failures takes the counts of Veils that failed since it last ran, by reason: the chats the Veil could not serve. The
// worker's log reports them once a minute, never one request at a time, so the host cannot tell which request held a
// detail. The prod alarm sums them.
func (p *PrivacyVeil) Failures() map[VeilFailed]int { return p.take(VeilFailure.outage) }

// Refusals takes the counts of Veils the chat itself ended since it last ran, by reason: a chat too large to scan, and
// a client that left during its scan. They say nothing of the filter's health, so the alarm leaves them out.
func (p *PrivacyVeil) Refusals() map[string]int {
	counts := map[string]int{}
	for f, n := range p.take(func(f VeilFailure) bool { return !f.outage() }) {
		counts[f.Reason.String()] += n
	}
	return counts
}

func (p *PrivacyVeil) take(which func(VeilFailure) bool) map[VeilFailed]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	counts := map[VeilFailed]int{}
	for f, n := range p.failures {
		if which(f.Reason) {
			counts[f] = n
			delete(p.failures, f)
		}
	}
	return counts
}

func (f VeilFailure) outage() bool { return f != VeilTooLarge && f != VeilCut }

func (p *PrivacyVeil) unknownLabels(n int) {
	if n == 0 {
		return
	}
	p.mu.Lock()
	p.unknown += n
	p.mu.Unlock()
}

// UnknownLabels takes the count of spans the filter labelled in a way this build does not know, and veiled as PII,
// since it last ran. The log names no label: the filter chooses them.
func (p *PrivacyVeil) UnknownLabels() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := p.unknown
	p.unknown = 0
	return n
}

type ReplyScans struct {
	Outcomes      map[string]int
	Calls, Tokens int
}

func (p *PrivacyVeil) TakeReplyScans() ReplyScans {
	p.mu.Lock()
	defer p.mu.Unlock()
	r := p.replyScans
	p.replyScans = ReplyScans{}
	return r
}

func (p *PrivacyVeil) replyScanned(outcome string, u privacyveil.Usage) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.replyScans.Outcomes == nil {
		p.replyScans.Outcomes = map[string]int{}
	}
	p.replyScans.Outcomes[outcome]++
	p.replyScans.Calls += u.Calls
	p.replyScans.Tokens += u.Tokens
}

func (p *PrivacyVeil) keepReply(ns privacyveil.Namespace, partition []byte, texts []string) {
	var segments []privacyveil.Segment
	for _, t := range texts {
		if _, hit := p.Cache.Get(ns, partition, t); !hit && t != "" {
			segments = append(segments, privacyveil.Segment{Text: t})
		}
	}
	if len(segments) == 0 {
		return
	}
	pieces := privacyveil.Plan(segments, func(int) bool { return true })
	n := privacyveil.Bytes(pieces)
	if n > p.maxBytes() {
		p.replyScanned(VeilTooLarge.String(), privacyveil.Usage{})
		return
	}
	p.mu.Lock()
	if p.backlog+n > veilReplyBacklog {
		p.mu.Unlock()
		p.replyScanned("backlogged", privacyveil.Usage{})
		return
	}
	p.backlog += n
	p.mu.Unlock()
	lanes, lane := p.filterLanes()
	p.replies.Go(func() {
		defer func() {
			p.mu.Lock()
			p.backlog -= n
			p.mu.Unlock()
		}()
		lane <- struct{}{}
		defer func() { <-lane }()
		ctx, cancel := context.WithTimeout(context.Background(), p.deadline())
		defer cancel()
		scanned, err := privacyveil.Scan(ctx, p.Filter, lanes, 1, segments, nil, pieces)
		p.unknownLabels(scanned.Usage.UnknownLabels)
		if err != nil {
			p.replyScanned(scanFailure(err, context.Background(), ctx).Reason.String(), scanned.Usage)
			return
		}
		for i, spans := range scanned.Fresh {
			p.Cache.Put(ns, partition, segments[i].Text, spans)
		}
		p.replyScanned("kept", scanned.Usage)
	})
}

// VeilOpening is what the relay tells the worker of a chat's Veil: whether the Veil is switched on, whether the
// caller's key requires it, and, for a key's unsealed chat, the partition its scans are cached under.
type VeilOpening struct {
	Enabled   bool   `json:"enabled,omitempty"`
	Floor     bool   `json:"floor,omitempty"`
	Partition []byte `json:"partition,omitempty"`
}

// VeilAdmission tells the relay a chat asked for the Veil, and how much of its text the filter will read: the calls
// it makes and their text, joints included, to the KiB.
type VeilAdmission struct {
	UncachedKiB int
	Pieces      int
}

// VeilMeasure is what a chat's Veil did: the filter's billable calls and tokens, the time the scan took, and why it
// failed, if it did.
type VeilMeasure struct {
	Calls, Tokens int
	Millis        int64
	Failed        VeilFailure `json:",omitzero"`
}

type VeilFailure uint8

const (
	VeilOK VeilFailure = iota
	VeilUnattested
	VeilUnreachable
	VeilOverloaded
	VeilTimeout
	VeilMalformed
	VeilSelfCheck
	VeilFailedOther
	// VeilTooLarge is a chat refused at /open for more uncached text than a scan may send. It is counted for the log,
	// and never crosses the wire in a measurement.
	VeilTooLarge
	// VeilCut is a scan the client left before it ended. The filter may be well.
	VeilCut
)

var veilFailureNames = enum.Names[VeilFailure]{VeilOK: "ok", VeilUnattested: "unattested", VeilUnreachable: "unreachable", VeilOverloaded: "overloaded",
	VeilTimeout: "timeout", VeilMalformed: "malformed", VeilSelfCheck: "self_check", VeilFailedOther: "other", VeilTooLarge: "too_large", VeilCut: "cut"}

func (f VeilFailure) FilterFailed() bool {
	switch f {
	case VeilUnattested, VeilUnreachable, VeilTimeout:
		return true
	case VeilOK, VeilOverloaded, VeilMalformed, VeilSelfCheck, VeilFailedOther, VeilTooLarge, VeilCut:
		return false
	}
	return false
}

type VeilFailed struct {
	Reason       VeilFailure
	FilterStatus int
	FilterCode   privacyveil.FilterCode
}

func (f VeilFailed) retryable() bool {
	switch f.Reason {
	case VeilOverloaded, VeilTimeout:
		return true
	case VeilUnreachable:
		return f.FilterStatus == 0 || f.FilterStatus >= http.StatusInternalServerError || (f.FilterStatus == http.StatusTooManyRequests && f.FilterCode.Retryable())
	case VeilOK, VeilUnattested, VeilMalformed, VeilSelfCheck, VeilFailedOther, VeilTooLarge, VeilCut:
		return false
	}
	return false
}

func (f VeilFailure) String() string { return veilFailureNames.String(f) }

func (f VeilFailure) MarshalText() ([]byte, error) { return veilFailureNames.MarshalText(f) }

// UnmarshalText reads a reason a newer worker names but this build does not as other, so the relay still settles.
func (f *VeilFailure) UnmarshalText(text []byte) error {
	if veilFailureNames.UnmarshalText(f, text) != nil {
		*f = VeilFailedOther
	}
	return nil
}

var (
	ErrVeilUnavailable   = apierr.Error{Status: http.StatusServiceUnavailable, Type: "server_error", Code: "privacy_veil_unavailable", Message: "The Privacy Veil can't serve this chat now, so it was not sent. Send it again later, or without privacy_veil."}
	errVeilTooLarge      = apierr.Invalid(http.StatusRequestEntityTooLarge, "privacy_veil_too_large", "The Privacy Veil scans at most "+kib(defaultVeilMaxBytes)+" of text the filter has not seen in a chat. Send less text, or the chat without privacy_veil.")
	errVeilMisplaced     = apierr.Invalid(http.StatusBadRequest, "privacy_veil_misplaced", "A sealed chat asks for the Privacy Veil in the seal's head, where the relay can't drop it, not in its body. Update morse-seal, or the client that sealed it.")
	errVeilRequired      = apierr.Invalid(http.StatusBadRequest, "privacy_veil_required", "This key requires the Privacy Veil, so privacy_veil may not be false.").Naming("key.privacy_veil")
	errVeilNotApplicable = apierr.Invalid(http.StatusBadRequest, "privacy_veil_not_applicable", "The Privacy Veil reads only chats the proxy can read, so it can't apply to an end-to-end encrypted chat or to this route, and a key that requires it serves only chats.")
)

func kib(n int) string {
	b, _ := json.Marshal(n >> 10)
	return string(b) + " KiB"
}

func veilAskRefusal(err error) error {
	return apierr.InvalidParameter(err.Error()).Naming(privacyVeilField)
}

func veilFieldRefusal(param string) error {
	return apierr.Invalid(http.StatusBadRequest, "privacy_veil_unsupported_field", "The Privacy Veil can't carry "+param+", which could hold text it would not read. Send the part as text or as a supported media part, or the chat without privacy_veil.").Naming(param)
}

// veilAsk is the chat's ask for the Veil, or nil when it asks for none. A sealed chat asks in its head; any other in
// its body; and a key's floor asks for every chat. A chat the worker cannot veil is refused, never served unveiled.
func (w *InProcess) veilAsk(o Opening, p protocol, req *chat.Request) (*privacyveil.Ask, error) {
	raw, inBody := req.Field(privacyVeilField)
	if o.inEnclave() {
		if inBody && o.veilHead == nil {
			return nil, errVeilMisplaced
		}
		raw = o.veilHead
	}
	ask, err := privacyveil.ParseAsk(raw)
	if err != nil {
		return nil, veilAskRefusal(err)
	}
	if o.PrivacyVeil.Floor {
		if string(bytes.TrimSpace(raw)) == "false" {
			return nil, errVeilRequired
		}
		ask.On = true
	}
	switch {
	case !ask.On:
		return nil, nil
	case p.scheme != nil:
		return nil, errVeilNotApplicable
	case !o.PrivacyVeil.Enabled || w.privacyVeil == nil:
		return nil, ErrVeilUnavailable
	}
	return &ask, nil
}

// veilNotHere refuses a route the Veil cannot read when the caller's key requires the Veil or the seal's head asks for
// it. Only a chat's opening reads the head's ask, so served, such a request would go out unveiled.
func veilNotHere(o Opening) error {
	ask, err := privacyveil.ParseAsk(o.veilHead)
	switch {
	case err != nil:
		return veilAskRefusal(err)
	case o.PrivacyVeil.Floor || ask.On:
		return errVeilNotApplicable
	}
	return nil
}

// openedVeil is a veiled chat between /open and the end of its run: what to scan, then the veil it made.
type openedVeil struct {
	ask        privacyveil.Ask
	keepsReply bool
	keepLimit  int
	segments   []privacyveil.Segment
	cached     map[int][]privacyveil.Span
	pieces     []privacyveil.Piece
	namespace  privacyveil.Namespace
	partition  []byte
	unveiled   []string
	veil       *privacyveil.Veil
}

// planVeil takes the client's own text, before any framing, plans the pieces /run sends the filter, and refuses a
// chat whose uncached text passes the cap or that carries a part the Veil cannot see into.
func (w *InProcess) planVeil(o Opening, ask privacyveil.Ask, original *chat.Request) (*openedVeil, error) {
	texts, err := original.VeilTexts()
	if unveilable, ok := errors.AsType[*chat.ErrUnveilable](err); ok {
		return nil, veilFieldRefusal(unveilable.Param)
	}
	if err != nil {
		return nil, err
	}
	v := &openedVeil{ask: ask, cached: map[int][]privacyveil.Span{}, unveiled: original.UnveiledKinds()}
	v.namespace, v.partition = veilPartition(o)
	for _, t := range texts {
		v.segments = append(v.segments, privacyveil.Segment{Text: t.Text, Literal: t.Role == "user" || t.Role == "system"})
	}
	for i, s := range v.segments {
		if spans, hit := w.privacyVeil.Cache.Get(v.namespace, v.partition, s.Text); hit {
			v.cached[i] = spans
		}
	}
	needs := func(i int) bool { _, hit := v.cached[i]; return !hit }
	whole := privacyveil.Plan(v.segments, needs)
	if privacyveil.Bytes(whole) > w.privacyVeil.maxBytes() {
		w.privacyVeil.failed(VeilFailed{Reason: VeilTooLarge})
		return nil, errVeilTooLarge
	}
	v.pieces = privacyveil.Spread(v.segments, needs, whole)
	v.keepsReply = w.privacyVeil.Cache.Keeps(v.namespace, v.partition)
	v.keepLimit = w.privacyVeil.maxBytes()
	return v, nil
}

func veilPartition(o Opening) (privacyveil.Namespace, []byte) {
	if o.inEnclave() {
		partition, err := base64.RawURLEncoding.DecodeString(o.veilPartition)
		if err != nil {
			return privacyveil.SealedPartition, nil
		}
		return privacyveil.SealedPartition, partition
	}
	return privacyveil.RelayPartition, o.PrivacyVeil.Partition
}

func (v *openedVeil) admission() *VeilAdmission {
	return &VeilAdmission{UncachedKiB: (privacyveil.Bytes(v.pieces) + 1023) / 1024, Pieces: len(v.pieces)}
}

// apply scans the chat, swaps every detail in the request it will send for its placeholder, and checks that no value
// is left in it. It fails closed: on any failure nothing is sent, and the reply is the refusal it writes.
func (o *openedChat) applyVeil(ctx context.Context, w *InProcess, rw http.ResponseWriter) (Measured, bool) {
	v, pv := o.veil, w.privacyVeil
	started := w.now()
	m := &VeilMeasure{}
	fail := func(failed VeilFailed) (Measured, bool) {
		f := failed.Reason
		m.Failed, m.Millis = f, w.now().Sub(started).Milliseconds()
		pv.failed(failed)
		refusal := ErrVeilUnavailable
		if failed.retryable() {
			rw.Header().Set("Retry-After", "5")
		}
		apierr.WriteError(rw, refusal)
		return Measured{Measurement: measure.Measurement{Outcome: measure.Failed, Unsent: true}, Unsampled: true, PrivacyVeil: m}, true
	}
	release, ok := pv.admit(privacyveil.Bytes(v.pieces))
	if !ok {
		return fail(VeilFailed{Reason: VeilOverloaded})
	}
	defer release()
	scanCtx, cancel := context.WithTimeout(ctx, pv.deadline())
	defer cancel()
	lanes, _ := pv.filterLanes()
	scanned, err := privacyveil.Scan(scanCtx, pv.Filter, lanes, privacyveil.Windows, v.segments, v.cached, v.pieces)
	m.Calls, m.Tokens = scanned.Usage.Calls, scanned.Usage.Tokens
	pv.unknownLabels(scanned.Usage.UnknownLabels)
	if err != nil {
		return fail(scanFailure(err, ctx, scanCtx))
	}
	for i, spans := range scanned.Fresh {
		pv.Cache.Put(v.namespace, v.partition, v.segments[i].Text, spans)
	}
	veil := privacyveil.New(v.segments, scanned.Spans)
	veiled, err := o.call.Request.Veiled(veil.Substitute)
	if err != nil {
		return fail(VeilFailed{Reason: VeilMalformed})
	}
	if field, held := veil.HoldsJSON(veiled.Forwarded()); held {
		pv.selfCheckIn(field)
		return fail(VeilFailed{Reason: VeilSelfCheck})
	}
	o.call.Request, v.veil, m.Millis = veiled, veil, w.now().Sub(started).Milliseconds()
	o.veilMeasure = m
	o.veilEntities = len(veil.Entities())
	if len(v.pieces) > 0 {
		pv.recordScan()
	}
	rw.Header().Set(HeaderPrivacyVeil, v.header())
	return Measured{}, false
}

func scanFailure(err error, ctx, scanCtx context.Context) VeilFailed {
	switch {
	case errors.Is(err, privacyveil.ErrUnattested), errors.Is(err, apierr.ErrUnattested):
		return VeilFailed{Reason: VeilUnattested}
	case errors.Is(err, privacyveil.ErrSpan), errors.Is(err, privacyveil.ErrMalformed):
		return VeilFailed{Reason: VeilMalformed}
	case ctx.Err() != nil:
		return VeilFailed{Reason: VeilCut}
	case errors.Is(scanCtx.Err(), context.DeadlineExceeded):
		return VeilFailed{Reason: VeilTimeout}
	}
	refused, _ := errors.AsType[privacyveil.FilterRefused](err)
	return VeilFailed{Reason: VeilUnreachable, FilterStatus: refused.Status, FilterCode: refused.Code}
}

func (o *openedChat) keepReply(w *InProcess, rv *replyVeil) {
	if o.veil == nil || !o.veil.keepsReply || rv == nil {
		return
	}
	if texts, ok := rv.said(); ok {
		w.privacyVeil.keepReply(o.veil.namespace, o.veil.partition, texts)
	}
}

// egressRefused ends a run whose sender's final body still held a detail, so nothing was sent. The Veil failed on
// Morse's side, and the vendor's health is not judged by it.
func (o *openedChat) egressRefused(w *InProcess, rw *replyWriter, ran Measured, refused error) Measured {
	w.privacyVeil.failed(VeilFailed{Reason: VeilSelfCheck})
	field := privacyveil.HeldInOther
	if leak, ok := errors.AsType[*privacyveil.Leak](refused); ok {
		field = leak.Field
	}
	w.privacyVeil.selfCheckIn(field)
	if rw.phase() == keptAlive {
		es := &eventStream{w: rw, rc: http.NewResponseController(rw)}
		_ = es.events(o.reply().Failed(ErrVeilUnavailable))
	} else {
		rw.Header().Del(HeaderPrivacyVeil)
		clearWalkHeaders(rw.Header())
		apierr.WriteError(rw, ErrVeilUnavailable)
	}
	m := VeilMeasure{Failed: VeilSelfCheck}
	if o.veilMeasure != nil {
		m = *o.veilMeasure
		m.Failed = VeilSelfCheck
	}
	return Measured{Measurement: measure.Measurement{Outcome: measure.Failed, Unsent: true}, Unsampled: true, PrivacyVeil: &m, FailedOver: ran.FailedOver, Late: ran.Late, Lingers: ran.Lingers}
}

func (v *openedVeil) header() string {
	if len(v.unveiled) == 0 {
		return "applied"
	}
	return `applied; unveiled="` + strings.Join(v.unveiled, " ") + `"`
}

// dropVeil lets go of the chat's text and its veil, which hold the details. The count after a run reads only the
// veiled call.
func (o *openedChat) dropVeil() {
	if o.veil != nil {
		o.veil.segments, o.veil.cached, o.veil.pieces, o.veil.veil = nil, nil, nil, nil
		o.veil = nil
	}
}
