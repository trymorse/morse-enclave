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
	PodAttempt            string
	MovableHandBack       bool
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
