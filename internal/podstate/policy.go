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

type LoopShadow struct {
	Flagged        int64 `json:"flagged"`
	TokensAfter    int64 `json:"tokens_after"`
	EndedNatural   int64 `json:"ended_natural"`
	EndedLength    int64 `json:"ended_length"`
	EndedCancelled int64 `json:"ended_cancelled"`
	EndedOther     int64 `json:"ended_other"`
}

func (l LoopShadow) Valid() bool {
	return l.Flagged >= 0 && l.TokensAfter >= 0 &&
		l.EndedNatural >= 0 && l.EndedLength >= 0 &&
		l.EndedCancelled >= 0 && l.EndedOther >= 0
}

type State struct {
	Policy             *Receipt              `json:"policy"`
	AcceptedBodyFields []string              `json:"accepted_body_fields"`
	RequestEncodings   []string              `json:"request_encodings,omitempty"`
	Models             map[string]Pressure   `json:"models"`
	LoopShadow         map[string]LoopShadow `json:"loop_shadow,omitempty"`
}

func (s State) TakesPodOnly() bool { return slices.Contains(s.AcceptedBodyFields, "pod_only") }

func (s State) TakesLane() bool { return slices.Contains(s.AcceptedBodyFields, "lane") }

func (s State) TakesYieldsSlot() bool { return slices.Contains(s.AcceptedBodyFields, "yields_slot") }

const (
	FieldSealedPreAdmit = "sealed_pre_admit"
	EncodingGzipAAD     = "gzip-aad"
)

func (s State) TakesPreAdmit() bool {
	return slices.Contains(s.AcceptedBodyFields, FieldSealedPreAdmit)
}

func (s State) TakesGzipRequest() bool {
	return slices.Contains(s.RequestEncodings, EncodingGzipAAD)
}

var ErrSlotRefused = errors.New("pod slot refused the call unsent")
