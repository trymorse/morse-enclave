package podstate

import (
	"errors"
	"slices"
	"time"

	"morse/backend/internal/apierr"
)

const QueueWait = 30 * time.Second

type Mode string

const (
	Fixed    Mode = "fixed"
	Adaptive Mode = "adaptive"
)

type Settings struct {
	Mode   Mode `json:"mode"`
	Speed  int  `json:"target_tokens_per_second"`
	WaitMS int  `json:"wait_bound_ms"`
}

func (s Settings) Validate() error {
	if (s.Mode != Fixed && s.Mode != Adaptive) || s.Speed < 1 || s.Speed > 1000 || s.WaitMS < 1 || int64(s.WaitMS) > QueueWait.Milliseconds() {
		return apierr.InvalidParameter("Pod policy requires fixed or adaptive mode, 1 to 1000 tokens/s, and a wait bound of 1 to 30000 ms.")
	}
	return nil
}

type Policy struct {
	Version uint64 `json:"version"`
	Settings
}

type Receipt struct {
	Version uint64 `json:"version"`
	Mode    Mode   `json:"mode"`
}

type State struct {
	Policy             *Receipt            `json:"policy"`
	AcceptedBodyFields []string            `json:"accepted_body_fields"`
	Models             map[string]Pressure `json:"models"`
}

func (s State) TakesPodOnly() bool { return slices.Contains(s.AcceptedBodyFields, "pod_only") }

func (s State) TakesLane() bool { return slices.Contains(s.AcceptedBodyFields, "lane") }

func (s State) TakesYieldsSlot() bool { return slices.Contains(s.AcceptedBodyFields, "yields_slot") }

func (s State) TakesCostAwareHandBack() bool {
	return slices.Contains(s.AcceptedBodyFields, "cost_aware_handback")
}

var ErrSlotRefused = errors.New("pod slot refused the call unsent")
