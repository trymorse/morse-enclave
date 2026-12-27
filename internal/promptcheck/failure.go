package promptcheck

import (
	"fmt"
	"net/http"

	"morse/backend/internal/enum"
)

type Failure uint8

const (
	FailedOther Failure = iota
	Unattested
	Unreachable
	Busy
	TimedOut
	Malformed
	Rejected
	UnknownRule
	NotConfigured
	ClipUnready
)

var failureNames = enum.Names[Failure]{FailedOther: "other", Unattested: "unattested", Unreachable: "unreachable", Busy: "busy", TimedOut: "timeout",
	Malformed: "malformed", Rejected: "rejected", UnknownRule: "unknown_rule", NotConfigured: "not_configured", ClipUnready: "clip_unready"}

func (f Failure) VendorFailed() bool {
	switch f {
	case Unattested, Unreachable, Busy, TimedOut:
		return true
	case FailedOther, Malformed, Rejected, UnknownRule, NotConfigured, ClipUnready:
		return false
	}
	return false
}

func (f Failure) String() string { return failureNames.String(f) }

func (f Failure) MarshalText() ([]byte, error) { return failureNames.MarshalText(f) }

// why: a relay meets a newer worker during a rollout, and a reason it cannot read must neither lose the run's
// measurement nor quiet the page.
func (f *Failure) UnmarshalText(text []byte) error {
	if failureNames.UnmarshalText(f, text) != nil {
		*f = FailedOther
	}
	return nil
}

type Down struct {
	Reason Failure
	Status int `json:",omitempty"`
}

var (
	ErrUnattested    = Down{Reason: Unattested}
	ErrMalformed     = Down{Reason: Malformed}
	ErrBusy          = Down{Reason: Busy, Status: http.StatusTooManyRequests}
	ErrNotConfigured = Down{Reason: NotConfigured}
	ErrClipUnready   = Down{Reason: ClipUnready}

	errUnknownRule = Down{Reason: UnknownRule}
)

func (d Down) Error() string {
	if d.Status == 0 {
		return fmt.Sprintf("the prompt check failed (%s)", d.Reason)
	}
	return fmt.Sprintf("the prompt check failed (%s, status %d)", d.Reason, d.Status)
}
