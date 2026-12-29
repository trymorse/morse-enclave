package health

import (
	"time"

	"morse/backend/internal/billing/money"
	"morse/backend/internal/chat"
	"morse/backend/internal/podstate"
)

type UltraCall struct {
	At                    time.Time
	Model, Endpoint, Exit string
	VendorCost            money.Micros
	PodAttempt, Pod       string
	MovableHandBack       bool
	TTFTMS                *int32
	ServedByVendor        bool
}

// why: the exits ultra_pod_calls admits beside the empty one, for a call that left no pod; enumsql generates
// is_ultra_pod_exit from UltraPodExitNames.
const (
	UltraExitOverflowShare = "overflow_share"
	UltraExitOutputCap     = "output_cap"
	UltraExitUnlisted      = "unlisted"
	UltraExitBreakerOpen   = "breaker_open"
	UltraExitHandedBack    = "handed_back"
	UltraExitBusy          = "busy"
	UltraExitStalled       = "stalled"
	UltraExitUpstreamFault = "upstream_fault"
	// why: the worker's slot guard refused the call unsent because its own pod list no longer authorizes the pod
	// granted, whether lapsed, drained or replaced; a signing outage then reads apart from a pod that fails.
	UltraExitSlotNotAuthorized = "slot_not_authorized"
	UltraExitCallerFilter      = "caller_filter"
	// why: MORS-8161. With ultra_heavy_on_host on, a heavy account's Abliterated call the pod handed back was answered
	// 429 instead of going to a vendor, so the refusals read apart from the hand-backs a vendor served.
	UltraExitHeavyRefused = "heavy_refused"
	// why: MORS-9222. With ultra_base_overflow_home on, a Base 1214 API key or account that recently overflowed to its
	// primary vendor stays on it for a fixed 5-minute TTL, so dashboards read pinned turns apart from busy hand-backs.
	UltraExitOverflowHome = "overflow_home"
	// why: MORS-9151. With ultra_vendor_spend_cap on, an over-cap Ultra account's 1214 call that the GPU host handed back,
	// or that no GPU host serves, was answered 429, the account's one vendor answer a minute being taken
	// or its hourly budget for them spent.
	UltraExitVendorCapRefused = "vendor_cap_refused"
)

func UltraPodExitNames() []string {
	return []string{
		UltraExitOverflowShare, UltraExitOutputCap, UltraExitUnlisted, UltraExitBreakerOpen, UltraExitHandedBack,
		UltraExitBusy, UltraExitStalled, UltraExitUpstreamFault, UltraExitSlotNotAuthorized, UltraExitCallerFilter,
		UltraExitHeavyRefused, UltraExitOverflowHome, UltraExitVendorCapRefused,
	}
}

type UltraPressure struct {
	At              time.Time
	Model, Endpoint string
	podstate.Pressure
	LoopShadow *podstate.LoopShadow
}

const (
	UltraEffortUnset  = "unset"
	UltraCallerApp    = "app"
	UltraCallerAPIKey = "api_key"
)

func UltraEffortNames() []string {
	return append([]string{UltraEffortUnset}, chat.EffortLadder...)
}

func UltraCallerKinds() []string {
	return []string{UltraCallerApp, UltraCallerAPIKey}
}

type ultraEffortKey struct {
	hour            time.Time
	accountID       [16]byte
	model           string
	callerKind      string
	effortAsked     string
	effortForwarded string
	onHost          bool
}

type UltraEffort struct {
	Hour            time.Time
	AccountID       [16]byte
	Model           string
	CallerKind      string
	EffortAsked     string
	EffortForwarded string
	OnHost          bool
	Calls           int64
	ReasoningTokens int64
	ReplyTokens     int64
}

func (r *Recorder) UltraEffort(row UltraEffort) {
	if r == nil || row.Calls <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ultraEfforts == nil {
		r.ultraEfforts = map[ultraEffortKey]*UltraEffort{}
	}
	key := ultraEffortKey{
		hour:            row.Hour.UTC().Truncate(time.Hour),
		accountID:       row.AccountID,
		model:           row.Model,
		callerKind:      row.CallerKind,
		effortAsked:     row.EffortAsked,
		effortForwarded: row.EffortForwarded,
		onHost:          row.OnHost,
	}
	if cur, ok := r.ultraEfforts[key]; ok {
		cur.Calls += row.Calls
		cur.ReasoningTokens += row.ReasoningTokens
		cur.ReplyTokens += row.ReplyTokens
		return
	}
	row.Hour = key.hour
	copy := row
	r.ultraEfforts[key] = &copy
}

func (r *Recorder) DrainUltraEfforts() []UltraEffort {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.ultraEfforts) == 0 {
		return nil
	}
	out := make([]UltraEffort, 0, len(r.ultraEfforts))
	for _, row := range r.ultraEfforts {
		out = append(out, *row)
	}
	r.ultraEfforts = nil
	return out
}

func (r *Recorder) UltraCall(row UltraCall) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ultraCalls = append(r.ultraCalls, row)
}

func (r *Recorder) UltraPressure(row UltraPressure) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ultraPressure = append(r.ultraPressure, row)
}

func (r *Recorder) DrainUltra() ([]UltraCall, []UltraPressure) {
	if r == nil {
		return nil, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	calls, pressure := r.ultraCalls, r.ultraPressure
	r.ultraCalls, r.ultraPressure = nil, nil
	return calls, pressure
}
