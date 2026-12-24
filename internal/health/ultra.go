package health

import (
	"time"

	"morse/backend/internal/billing/money"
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
	// why: MORS-7816. With ultra_base_overflow_home on, a Base 1214 chat that recently overflowed to a vendor stays on
	// that vendor for a 5-minute sliding TTL, so dashboards read pinned vendor turns apart from busy hand-backs.
	UltraExitOverflowHome = "overflow_home"
)

func UltraPodExitNames() []string {
	return []string{
		UltraExitOverflowShare, UltraExitOutputCap, UltraExitUnlisted, UltraExitBreakerOpen, UltraExitHandedBack,
		UltraExitBusy, UltraExitStalled, UltraExitUpstreamFault, UltraExitSlotNotAuthorized, UltraExitCallerFilter,
		UltraExitHeavyRefused, UltraExitOverflowHome,
	}
}

type UltraPressure struct {
	At              time.Time
	Model, Endpoint string
	podstate.Pressure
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
