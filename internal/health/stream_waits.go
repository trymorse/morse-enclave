package health

import "time"

// why: the time before a reply's first byte is its time to first token, so neither wait counts it.
type StreamWaits struct {
	idleSince        time.Time
	Upstream, Caller time.Duration
}

func (s *StreamWaits) Begin() time.Time {
	now := time.Now()
	if !s.idleSince.IsZero() {
		s.Upstream += now.Sub(s.idleSince)
	}
	return now
}

func (s *StreamWaits) End(began time.Time, wrote bool) {
	if s.idleSince.IsZero() && !wrote {
		return
	}
	now := time.Now()
	if !s.idleSince.IsZero() {
		s.Caller += now.Sub(began)
	}
	s.idleSince = now
}

func (s *StreamWaits) Wrote() bool { return !s.idleSince.IsZero() }
