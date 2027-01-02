package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/attestation"
	"morse/backend/internal/attested"
	"morse/backend/internal/chat"
	"morse/backend/internal/clip"
	"morse/backend/internal/door"
	"morse/backend/internal/health"
	"morse/backend/internal/keypool"
	"morse/backend/internal/phala"
	"morse/backend/internal/podpins"
	"morse/backend/internal/routesdata"
	"morse/backend/internal/tinfoil"
	"morse/backend/internal/vendorpins"
	"morse/backend/internal/worker"
)

type message uint8

const (
	configInvalid message = iota
	listening
	shuttingDown
	serveFailed
	vsockListenFailed
	routeFailed
	lookupVendorBusy
	vendorRefused
	vendorUnanswered
	upstreamErrorChunk
	midstreamBreak
	unknownReplyField
	vendorUsageMissing
	videoRefused
	linkRefused
	resultUnmarked
	researchUnwrapped
	upstreamAttested
	upstreamDrifted
	upstreamRefused
	upstreamRefusedKeyHeld
	upstreamUnpinned
	upstreamRefreshFailed
	tinfoilListRead
	tinfoilListRefuses
	tinfoilListFailed
	tinfoilEnclaveUnlisted
	doorListening
	doorServeFailed
	doorConnectionRefused
	doorRelayFailed
	vendorPinsFailed
	vendorPinsWouldSwap
	vendorPinsSwapped
	podPinsFailed
	podPinsSwapped
	routesDataNothingOffered
	routesDataRefused
	routesDataWouldLoad
	routesDataRecheckPanicked
	privacyVeilUnavailable
	privacyVeilScanned
	privacyVeilRefused
	privacyFilterLabelUnknown
	privacyVeilReplyScans
	clipUploadStored
	clipRefServed
	clipUploadRefused
	chatCutStep
	keyPoolLoaded
	keyPoolFailover
	keyPoolCircuit
	phalaServerServes
	phalaServerRefused
	phalaServersUnserved
)

var messages = [...]struct {
	text  string
	level slog.Level
}{
	configInvalid:             {"config invalid", slog.LevelError},
	listening:                 {"listening", slog.LevelInfo},
	shuttingDown:              {"shutting down", slog.LevelInfo},
	serveFailed:               {"serve failed", slog.LevelError},
	vsockListenFailed:         {"vsock listen failed", slog.LevelWarn},
	routeFailed:               {"route failed", slog.LevelWarn},
	lookupVendorBusy:          {"lookup vendor busy", slog.LevelWarn},
	vendorRefused:             {"vendor refused", slog.LevelWarn},
	vendorUnanswered:          {"vendor unanswered", slog.LevelWarn},
	upstreamErrorChunk:        {"upstream error chunk", slog.LevelWarn},
	midstreamBreak:            {"midstream break", slog.LevelWarn},
	unknownReplyField:         {"e2ee reply carried a field the gate does not know", slog.LevelWarn},
	vendorUsageMissing:        {"sealed reply ended with no vendor usage, billed on its frames", slog.LevelWarn},
	videoRefused:              {"video refused", slog.LevelWarn},
	linkRefused:               {"result link refused", slog.LevelWarn},
	resultUnmarked:            {"result sent without its AI mark", slog.LevelWarn},
	researchUnwrapped:         {"parallel research report unwrapped from its answer object", slog.LevelWarn},
	upstreamAttested:          {"upstream attested", slog.LevelInfo},
	upstreamDrifted:           {"upstream attested with drift", slog.LevelWarn},
	upstreamRefused:           {"upstream refused", slog.LevelWarn},
	upstreamRefusedKeyHeld:    {"upstream refused, but its key is still served", slog.LevelWarn},
	upstreamUnpinned:          {"upstream unpinned", slog.LevelWarn},
	upstreamRefreshFailed:     {"upstream attestation refresh failed", slog.LevelWarn},
	tinfoilListRead:           {"tinfoil router list read", slog.LevelInfo},
	tinfoilListRefuses:        {"tinfoil router list refuses the model", slog.LevelWarn},
	tinfoilListFailed:         {"tinfoil router list read failed", slog.LevelWarn},
	tinfoilEnclaveUnlisted:    {"tinfoil reply from an unlisted enclave", slog.LevelWarn},
	doorListening:             {"door listening", slog.LevelInfo},
	doorServeFailed:           {"door serve failed", slog.LevelError},
	doorConnectionRefused:     {"door connection refused", slog.LevelWarn},
	doorRelayFailed:           {"door relay failed", slog.LevelWarn},
	vendorPinsFailed:          {"vendor pins release refused, active set kept", slog.LevelWarn},
	vendorPinsWouldSwap:       {"vendor pins would swap (log mode, nothing swapped)", slog.LevelInfo},
	vendorPinsSwapped:         {"vendor pins swapped", slog.LevelInfo},
	podPinsFailed:             {"pod list refused, active pods kept", slog.LevelWarn},
	podPinsSwapped:            {"pod list swapped", slog.LevelInfo},
	routesDataNothingOffered:  {"routes data: the host offered no routes file (log mode), serving the image's own", slog.LevelInfo},
	routesDataRefused:         {"routes file refused (log mode), serving the image's own", slog.LevelWarn},
	routesDataWouldLoad:       {"routes would load (log mode, nothing loaded)", slog.LevelInfo},
	routesDataRecheckPanicked: {"routes re-check panicked (log mode), serving the image's own", slog.LevelError},
	// Once a minute, never per request: a line timed to one request would tell the host it held a detail.
	privacyVeilUnavailable:    {"privacy veil unavailable", slog.LevelWarn},
	privacyVeilScanned:        {"privacy veil scanned", slog.LevelInfo},
	privacyVeilRefused:        {"privacy veil refused", slog.LevelInfo},
	privacyFilterLabelUnknown: {"privacy filter label unknown", slog.LevelWarn},
	privacyVeilReplyScans:     {"privacy veil reply scans", slog.LevelInfo},
	clipUploadStored:          {"clip upload stored sealed", slog.LevelInfo},
	clipRefServed:             {"ref image served from sealed store", slog.LevelInfo},
	clipUploadRefused:         {"clip or ref transfer refused", slog.LevelWarn},
	chatCutStep:               {"chat cut step", slog.LevelInfo},
	keyPoolLoaded:             {"key pool loaded", slog.LevelInfo},
	keyPoolFailover:           {"key_pool_failover", slog.LevelWarn},
	keyPoolCircuit:            {"key_pool_circuit", slog.LevelWarn},
	phalaServerServes:         {"phala model server passed", slog.LevelInfo},
	phalaServerRefused:        {"phala model server refused", slog.LevelWarn},
	phalaServersUnserved:      {"phala model servers unserved", slog.LevelWarn},
}

type fields struct {
	Route      string
	Scope      string
	Service    string
	Host       string
	Endpoint   string
	Sent       *bool
	Outcome    *health.Outcome
	Status     int
	Code       *chat.ErrorCode
	Shape      *chat.RefusedShape
	VendorCode string
	Sentence   apierr.RefusalSentence
	Duration   time.Duration
	Count      int
	Calls      int
	Tokens     int
	Generation uint64
	Reason     string
	Drift      string
	Pins       []slog.Attr
	Routes     []slog.Attr
	List       []slog.Attr
	Phala      []slog.Attr
	Cut        *worker.CutEvent
	Link       *health.Link
	BaseEnv    string
	KeyEnv     string
	NextKeyEnv string
	State      string
	Slots      string
}

const unlisted = "unlisted"

type logger struct {
	out   *slog.Logger
	names []string
}

func newLogger(w io.Writer, names []string) *logger {
	return &logger{out: slog.New(slog.NewJSONHandler(w, nil)), names: names}
}

func (l *logger) listed(name string) string {
	if slices.Contains(l.names, name) {
		return name
	}
	return unlisted
}

func (l *logger) log(m message, f fields) {
	attrs := []slog.Attr{}
	if f.Route != "" {
		attrs = append(attrs, slog.String("route", l.listed(f.Route)))
	}
	if f.Scope != "" {
		attrs = append(attrs, slog.String("scope", l.listed(f.Scope)))
	}
	if f.Service != "" {
		attrs = append(attrs, slog.String("service", l.listed(f.Service)))
	}
	if f.Host != "" {
		attrs = append(attrs, slog.String("host", f.Host))
	}
	if l := f.Link; l != nil {
		attrs = append(attrs, slog.String("scheme", l.Scheme), slog.String("host", l.Host), slog.String("path_segment", l.Segment))
	}
	if f.Endpoint != "" {
		attrs = append(attrs, slog.String("endpoint", f.Endpoint))
	}
	if f.Sent != nil {
		attrs = append(attrs, slog.Bool("sent", *f.Sent))
	}
	if f.Outcome != nil {
		attrs = append(attrs, slog.String("outcome", f.Outcome.String()))
	}
	if f.Status != 0 {
		attrs = append(attrs, slog.Int("status", f.Status))
	}
	if f.Code != nil {
		attrs = append(attrs, slog.String("code", f.Code.String()))
	}
	if s := f.Shape; s != nil {
		s.VisitAttrs(
			func(k, v string) { attrs = append(attrs, slog.String(k, v)) },
			func(k string, v int) { attrs = append(attrs, slog.Int(k, v)) },
			func(k string, v bool) { attrs = append(attrs, slog.Bool(k, v)) },
		)
	}
	if f.VendorCode != "" {
		attrs = append(attrs, slog.String("vendor_code", f.VendorCode))
	}
	if f.Sentence != apierr.NoRefusalSentence {
		attrs = append(attrs, slog.String("refusal_sentence", f.Sentence.String()))
	}
	if f.Duration != 0 {
		attrs = append(attrs, slog.Int64("duration_ms", f.Duration.Milliseconds()))
	}
	if f.Count != 0 {
		attrs = append(attrs, slog.Int("count", f.Count))
	}
	if f.Calls != 0 {
		attrs = append(attrs, slog.Int("calls", f.Calls))
	}
	if f.Tokens != 0 {
		attrs = append(attrs, slog.Int("tokens", f.Tokens))
	}
	if f.Generation != 0 {
		attrs = append(attrs, slog.Uint64("generation", f.Generation))
	}
	if f.Reason != "" {
		attrs = append(attrs, slog.String("reason", f.Reason))
	}
	if f.Drift != "" {
		attrs = append(attrs, slog.String("drift", f.Drift))
	}
	if f.BaseEnv != "" {
		attrs = append(attrs, slog.String("base_env", f.BaseEnv))
	}
	if f.KeyEnv != "" {
		attrs = append(attrs, slog.String("key_env", f.KeyEnv))
	}
	if f.NextKeyEnv != "" {
		attrs = append(attrs, slog.String("next_key_env", f.NextKeyEnv))
	}
	if f.State != "" {
		attrs = append(attrs, slog.String("state", f.State))
	}
	if f.Slots != "" {
		attrs = append(attrs, slog.String("slots", f.Slots))
	}
	if c := f.Cut; c != nil {
		attrs = append(attrs, slog.Uint64("call", c.Call), slog.String("seal", c.Seal), slog.String("step", c.Step.String()))
		if c.Step == worker.CutTriggered {
			attrs = append(attrs, slog.Int("vendor_open", c.Open), slog.Int("vendor_sent", c.Sent))
		}
		attrs = append(attrs, slog.Int64("since_trigger_us", c.Since.Microseconds()))
	}
	attrs = append(attrs, f.Pins...)
	attrs = append(attrs, f.Routes...)
	attrs = append(attrs, f.List...)
	attrs = append(attrs, f.Phala...)
	l.out.LogAttrs(context.Background(), messages[m].level, messages[m].text, attrs...)
}

// vendorPins logs a loader event. A release's sequence, statement hash and pin counts are public, so they may
// leave the enclave as they are.
func (l *logger) vendorPins(e vendorpins.Event) {
	pins := []slog.Attr{slog.String("active", e.From.String())}
	m := vendorPinsFailed
	switch e.Kind {
	case vendorpins.WouldSwap, vendorpins.Swapped:
		m = vendorPinsWouldSwap
		if e.Kind == vendorpins.Swapped {
			m = vendorPinsSwapped
		}
		pins = append(pins, slog.String("release", e.To.String()), slog.String("diff", e.Diff))
	default:
		pins = append(pins, slog.String("err", e.Err.Error()))
	}
	l.log(m, fields{Pins: pins})
}

// why: a list's sequence and pod addresses are on the public statements branch, so they may leave the enclave as
// they are.
func (l *logger) podPins(e podpins.Event) {
	pins := []slog.Attr{slog.Uint64("active", e.From)}
	switch e.Kind {
	case podpins.Swapped:
		l.log(podPinsSwapped, fields{Pins: append(pins, slog.Uint64("list", e.To), slog.String("diff", e.Diff))})
	case podpins.Failed:
		l.log(podPinsFailed, fields{Pins: append(pins, slog.String("err", e.Err.Error()))})
	default:
		panic(fmt.Sprintf("podpins event kind %d", e.Kind))
	}
}

// why: Phala's gateway lists the model and session id to anyone, and the line comes from the background refresh,
// never timed to a request.
func (l *logger) phalaServerJudged(j phala.Judged) {
	attrs := []slog.Attr{slog.String("mode", string(j.Mode)), slog.String("model", j.Model), slog.String("session", j.Session), slog.String("cause", string(j.Cause))}
	m := phalaServerServes
	if j.Cause != phala.Serves {
		m = phalaServerRefused
	}
	l.log(m, fields{Phala: attrs})
}

func (l *logger) phalaServersUnserved(u phala.Unserved) {
	causes := make([]string, 0, len(u.Causes))
	for _, c := range slices.Sorted(maps.Keys(u.Causes)) {
		causes = append(causes, fmt.Sprintf("%s=%d", c, u.Causes[c]))
	}
	l.log(phalaServersUnserved, fields{Count: u.Listed, Phala: []slog.Attr{slog.String("mode", string(u.Mode)), slog.String("model", u.Model), slog.String("causes", strings.Join(causes, ","))}})
}

func (l *logger) routesData(e routesdata.Event) {
	attrs := []slog.Attr{slog.String("boot_sha256", e.BootSHA256)}
	m := routesDataRefused
	switch e.Kind {
	case routesdata.NothingOffered:
		m = routesDataNothingOffered
	case routesdata.WouldLoad:
		m = routesDataWouldLoad
		attrs = append(attrs,
			slog.Uint64("sequence", e.Offered.Sequence),
			slog.String("statement_sha256", e.Offered.StatementSHA256),
			slog.String("file_sha256", e.Offered.FileSHA256),
			slog.String("signed", e.Offered.Signed.UTC().Format(time.RFC3339)),
			slog.Bool("same_as_boot", e.SameAsBoot))
	default:
		attrs = append(attrs, slog.String("err", e.Err.Error()))
	}
	l.log(m, fields{Routes: attrs})
}

// why: a live check that a stopped chat's vendor request ends reads these lines from the served dev worker. A line
// timed to one chat would tell a prod host when a person stopped it, so only a dev worker, whose chats are tests,
// writes them.
func cutRecordIn(environment string, l *logger) func(worker.CutEvent) {
	if environment != "dev" {
		return nil
	}
	return func(e worker.CutEvent) { l.log(chatCutStep, fields{Route: e.Model, Reason: e.Reason, Cut: &e}) }
}

func (l *logger) configFailed(err error) {
	l.out.LogAttrs(context.Background(), messages[configInvalid].level, messages[configInvalid].text, slog.String("err", err.Error()))
}

func (l *logger) VideoRefused(model, reason string) {
	l.log(videoRefused, fields{Route: model, Reason: reason})
}

// why: a vendor that moves its files is named by the host and first path segment of the link Morse refused; the rest
// of the link, which carries a signature and a file name, never leaves.
func (l *logger) LinkRefused(model string, at health.Link) {
	l.log(linkRefused, fields{Route: model, Link: &at})
}

func (l *logger) Unmarked(model string) { l.log(resultUnmarked, fields{Route: model}) }

func (l *logger) Failed(route string, err error) {
	outcome := health.Classify(health.Evidence{Err: err})
	l.log(routeFailed, fields{Route: route, Outcome: &outcome})
}

func (l *logger) LookupBusy(service string) { l.log(lookupVendorBusy, fields{Service: service}) }

func (l *logger) VendorRefused(e worker.VendorRefusal) {
	l.log(vendorRefused, fields{Route: e.Model, Host: e.Host, Status: e.Status, VendorCode: e.Code, Sentence: e.Sentence, KeyEnv: e.KeyEnv})
}

func (l *logger) VendorUnanswered(model, endpoint string, outcome health.Outcome, sent bool) {
	l.log(vendorUnanswered, fields{Route: model, Endpoint: endpoint, Outcome: &outcome, Sent: &sent})
}

func (l *logger) VendorUnansweredKey(model, endpoint string, outcome health.Outcome, sent bool, keyEnv string) {
	l.log(vendorUnanswered, fields{Route: model, Endpoint: endpoint, Outcome: &outcome, Sent: &sent, KeyEnv: keyEnv})
}

func (l *logger) keyPoolsLoaded(pools map[string]*keypool.Pool) {
	for _, baseEnv := range slices.Sorted(maps.Keys(pools)) {
		pool := pools[baseEnv]
		if pool == nil || pool.Len() <= 1 {
			continue
		}
		slots := pool.Slots()
		names := make([]string, len(slots))
		for i, s := range slots {
			names[i] = s.EnvName
		}
		l.log(keyPoolLoaded, fields{BaseEnv: baseEnv, Count: len(slots), Slots: strings.Join(names, ",")})
	}
}

func (l *logger) keyPoolEvent(ev keypool.Event) {
	outcome := ev.Outcome
	switch ev.Kind {
	case keypool.EventFailover:
		l.log(keyPoolFailover, fields{BaseEnv: ev.BaseEnv, KeyEnv: ev.KeyEnv, NextKeyEnv: ev.NextKeyEnv, Outcome: &outcome})
	case keypool.EventCircuitOpen:
		l.log(keyPoolCircuit, fields{BaseEnv: ev.BaseEnv, KeyEnv: ev.KeyEnv, State: "open", Outcome: &outcome, Duration: ev.Backoff})
	case keypool.EventCircuitClose:
		l.log(keyPoolCircuit, fields{BaseEnv: ev.BaseEnv, KeyEnv: ev.KeyEnv, State: "closed", Outcome: &outcome})
	}
}

func (l *logger) UpstreamErrorChunk(model, host string, code chat.ErrorCode, shape *chat.RefusedShape) {
	l.log(upstreamErrorChunk, fields{Route: model, Host: host, Code: &code, Shape: shape})
}

func (l *logger) MidstreamBreak(model, host string, reason health.MidstreamReason) {
	l.log(midstreamBreak, fields{Route: model, Host: host, Reason: reason.String()})
}

func (l *logger) UnknownReplyField(model, _ string) { l.log(unknownReplyField, fields{Route: model}) }

func (l *logger) VendorUsageMissing(model string) { l.log(vendorUsageMissing, fields{Route: model}) }
func (l *logger) Listening()                      { l.log(doorListening, fields{}) }

func (l *logger) ConnectionRefused(r door.ConnectionRefusal) {
	l.log(doorConnectionRefused, fields{Reason: r.String()})
}

func (l *logger) RelayFailed(pattern string, f door.Failure) {
	l.log(doorRelayFailed, fields{Route: pattern, Reason: f.String()})
}

var attestations = map[attested.Kind]message{
	attested.Anchored:           upstreamAttested,
	attested.Verified:           upstreamAttested,
	attested.Refused:            upstreamRefused,
	attested.Unlisted:           upstreamRefused,
	attested.EndpointRefused:    upstreamRefused,
	attested.RefusedKeyHeld:     upstreamRefusedKeyHeld,
	attested.GPUVerdictWithheld: upstreamRefused,
	attested.Unpinned:           upstreamUnpinned,
	attested.RefreshFailed:      upstreamRefreshFailed,
}

func is(target error) func(error) bool { return func(err error) bool { return errors.Is(err, target) } }

var unheldReasons = []struct {
	reason  string
	matches func(error) bool
}{
	{"lapsed", is(attested.ErrLapsed)},
	{"disowned", is(attested.ErrDisowned)},
	{"refused", is(attested.ErrReportRefused)},
	{"no_endpoint", is(attested.ErrNoEndpoint)},
	{"unjudged", attestation.Unjudged},
}

func reasonOf(err error) string {
	for _, r := range unheldReasons {
		if r.matches(err) {
			return r.reason
		}
	}
	return "fetch_failed"
}

func driftOf(err error) string {
	var refusal *attestation.AnchorRefusal
	if !errors.As(err, &refusal) {
		return ""
	}
	return driftNames(refusal.Drifts)
}

func driftNames(drifts []attestation.Drift) string {
	names := make([]string, len(drifts))
	for i, d := range drifts {
		names[i] = d.Field
	}
	slices.Sort(names)
	return strings.Join(slices.Compact(names), ",")
}

// served is a drift the gate serves before anyone reviewed it: a release the pins don't list, or a TCB
// behind the pinned floor. Each warns until the pins catch up.
func served(d attestation.Drift) bool {
	return d.Kind == attestation.DriftRelease || d.Kind == attestation.DriftStaleTCB
}

func (l *logger) attestation(ev attested.Event) {
	m, known := attestations[ev.Kind]
	if !known {
		return
	}
	f := fields{Scope: ev.Scope, Generation: ev.Generation, Count: len(ev.Keys)}
	if (m == upstreamUnpinned || m == upstreamRefreshFailed) && ev.Err != nil {
		f.Reason, f.Drift = reasonOf(ev.Err), driftOf(ev.Err)
	}
	if m == upstreamAttested && slices.ContainsFunc(ev.Drift, served) {
		m, f.Drift = upstreamDrifted, driftNames(ev.Drift)
	}
	l.log(m, f)
}

func (l *logger) tinfoilList(ev tinfoil.ListEvent) {
	switch ev := ev.(type) {
	case tinfoil.ListRead:
		m := tinfoilListRead
		if ev.Admission != tinfoil.Admitted {
			m = tinfoilListRefuses
		}
		l.log(m, fields{Reason: ev.Admission.String(), Count: ev.Enclaves, List: []slog.Attr{
			slog.String("model", ev.Model), slog.String("router", ev.Version), slog.String("project", ev.Project),
			slog.String("tag", ev.Tag), slog.String("revision", ev.Revision), slog.Int("enclaves", ev.Enclaves),
		}})
	case tinfoil.ListFailed:
		l.log(tinfoilListFailed, fields{List: []slog.Attr{slog.String("err", ev.Err.Error())}})
	case tinfoil.EnclavesUnlisted:
		l.log(tinfoilEnclaveUnlisted, fields{Host: ev.Enclave, Count: ev.Count, List: []slog.Attr{slog.String("model", ev.Model)}})
	}
}

func discarded() *stdlog.Logger { return stdlog.New(io.Discard, "", 0) }

func silenceStandardLogger() { stdlog.SetOutput(io.Discard) }

// privacyFilterLabelsUnknown counts the spans the filter labelled in a way this build does not know. It names no
// label: the filter chooses them.
func (l *logger) privacyFilterLabelsUnknown(n int) {
	l.log(privacyFilterLabelUnknown, fields{Count: n})
}

func (l *logger) privacyVeilFailures(counts map[worker.VeilFailed]int) {
	inOrder := func(a, b worker.VeilFailed) int {
		return cmp.Or(cmp.Compare(a.Reason, b.Reason), cmp.Compare(a.FilterStatus, b.FilterStatus), cmp.Compare(a.FilterCode, b.FilterCode))
	}
	for _, failed := range slices.SortedFunc(maps.Keys(counts), inOrder) {
		l.log(privacyVeilUnavailable, fields{Reason: failed.Reason.String(), Status: failed.FilterStatus, VendorCode: failed.FilterCode.String(), Count: counts[failed]})
	}
}

func (l *logger) privacyVeilScanned(n int) {
	l.log(privacyVeilScanned, fields{Count: n})
}

func (l *logger) privacyVeilReplyScans(r worker.ReplyScans) {
	for _, outcome := range slices.Sorted(maps.Keys(r.Outcomes)) {
		l.log(privacyVeilReplyScans, fields{Reason: outcome, Count: r.Outcomes[outcome]})
	}
	if r.Calls > 0 || r.Tokens > 0 {
		l.log(privacyVeilReplyScans, fields{Reason: "spent", Calls: r.Calls, Tokens: r.Tokens})
	}
}

// privacyVeilRefusals logs the minute's Veils that the chat ended itself, too large or left by its client, apart from
// the failures the alarm sums.
func (l *logger) privacyVeilRefusals(counts map[string]int) {
	for _, reason := range slices.Sorted(maps.Keys(counts)) {
		l.log(privacyVeilRefused, fields{Reason: reason, Count: counts[reason]})
	}
}

func (l *logger) clipUpload(o clip.Outcome) {
	m := clipUploadRefused
	switch o {
	case clip.Stored:
		m = clipUploadStored
	case clip.Served:
		m = clipRefServed
	case clip.Refused, clip.Busy, clip.StoreFailed, clip.UploadBroken:
		m = clipUploadRefused
	}
	l.log(m, fields{Reason: string(o)})
}
