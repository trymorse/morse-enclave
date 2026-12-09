package keypool

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"morse/backend/internal/health"
)

const (
	maxAttemptsPerRequest = 3
	recentOutcomes        = 20

	unavailableInitialBackoff = 60 * time.Second
	faultInitialBackoff       = 30 * time.Second
	maxBackoff                = 5 * time.Minute

	faultStreakThreshold = 5
	faultWindowThreshold = 10
	faultWindow          = 30 * time.Second
)

type EventKind uint8

const (
	EventFailover EventKind = iota
	EventCircuitOpen
	EventCircuitClose
)

type Event struct {
	Kind       EventKind
	BaseEnv    string
	KeyEnv     string
	NextKeyEnv string
	Outcome    health.Outcome
	Backoff    time.Duration
}

type Option func(*Pool)

func WithMode(mode Mode) Option {
	return func(p *Pool) { p.mode = mode }
}

func WithClock(now func() time.Time) Option {
	return func(p *Pool) {
		if now != nil {
			p.now = now
		}
	}
}

func WithObserve(fn func(Event)) Option {
	return func(p *Pool) { p.observe = fn }
}

type breakerPhase uint8

const (
	breakerClosed breakerPhase = iota
	breakerOpen
	breakerProbing
)

type recorded struct {
	at     time.Time
	failed bool
}

type slotState struct {
	slot   Slot
	phase  breakerPhase
	opens  uint64
	streak int
	recent [recentOutcomes]recorded
	next   int
	until  time.Time
	wait   time.Duration
}

type attemptSlot struct {
	index    int
	slot     Slot
	probeTag uint64
	fallback bool
}

type Pool struct {
	baseEnv string
	mode    Mode
	now     func() time.Time
	observe func(Event)

	rr    atomic.Uint64
	mu    sync.Mutex
	slots []slotState
}

func New(baseEnv string, slots []Slot, opts ...Option) *Pool {
	states := make([]slotState, len(slots))
	for i, s := range slots {
		states[i] = slotState{slot: s}
	}
	p := &Pool{
		baseEnv: baseEnv,
		mode:    ModeActiveActive,
		now:     time.Now,
		slots:   states,
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

func (p *Pool) BaseEnv() string { return p.baseEnv }

func (p *Pool) Len() int { return len(p.slots) }

func (p *Pool) Slots() []Slot {
	out := make([]Slot, len(p.slots))
	for i := range p.slots {
		out[i] = p.slots[i].slot
	}
	return out
}

func (p *Pool) Mode() Mode { return p.mode }

func (p *Pool) order(a Affinity) []attemptSlot {
	if len(p.slots) == 0 {
		return nil
	}
	if !a.UsePool || len(p.slots) == 1 {
		return []attemptSlot{{index: 0, slot: p.slots[0].slot}}
	}

	now := p.now()
	p.mu.Lock()
	var (
		healthy     []attemptSlot
		probeIdx    = -1
		probeUntil  time.Time
		earliestIdx = -1
		earliestAt  time.Time
	)
	for i := range p.slots {
		st := &p.slots[i]
		if st.phase == breakerClosed {
			healthy = append(healthy, attemptSlot{index: i, slot: st.slot})
			continue
		}
		if !now.Before(st.until) {
			if probeIdx < 0 || st.until.Before(probeUntil) || (st.until.Equal(probeUntil) && st.slot.Number < p.slots[probeIdx].slot.Number) {
				probeIdx = i
				probeUntil = st.until
			}
		}
		if earliestIdx < 0 || st.until.Before(earliestAt) || (st.until.Equal(earliestAt) && st.slot.Number < p.slots[earliestIdx].slot.Number) {
			earliestIdx = i
			earliestAt = st.until
		}
	}
	var probe *attemptSlot
	if probeIdx >= 0 {
		st := &p.slots[probeIdx]
		st.phase = breakerProbing
		st.until = now.Add(st.wait)
		probe = &attemptSlot{index: probeIdx, slot: st.slot, probeTag: st.opens}
	}
	var fallback *attemptSlot
	if len(healthy) == 0 && probe == nil && earliestIdx >= 0 {
		st := &p.slots[earliestIdx]
		fallback = &attemptSlot{index: earliestIdx, slot: st.slot, fallback: true}
	}
	p.mu.Unlock()

	if len(healthy) == 0 {
		if probe != nil {
			return []attemptSlot{*probe}
		}
		if fallback != nil {
			return []attemptSlot{*fallback}
		}
		return []attemptSlot{{index: 0, slot: p.slots[0].slot}}
	}

	p.rankHealthy(healthy, a)
	if probe != nil {
		out := make([]attemptSlot, 0, len(healthy)+1)
		out = append(out, *probe)
		out = append(out, healthy...)
		return out
	}
	return healthy
}

func (p *Pool) rankHealthy(healthy []attemptSlot, a Affinity) {
	if p.mode == ModeActiveStandby {
		slices.SortFunc(healthy, func(x, y attemptSlot) int {
			return cmp.Compare(x.slot.Number, y.slot.Number)
		})
		return
	}
	if !a.HasSeed {
		start := int((p.rr.Add(1) - 1) % uint64(len(healthy)))
		if start > 0 {
			rotated := make([]attemptSlot, len(healthy))
			n := copy(rotated, healthy[start:])
			copy(rotated[n:], healthy[:start])
			copy(healthy, rotated)
		}
		return
	}
	type scored struct {
		item  attemptSlot
		score [32]byte
	}
	items := make([]scored, len(healthy))
	for i, item := range healthy {
		items[i] = scored{item: item, score: rendezvousScore(a.Seed, item.slot.EnvName)}
	}
	slices.SortFunc(items, func(x, y scored) int {
		if c := bytes.Compare(y.score[:], x.score[:]); c != 0 {
			return c
		}
		return cmp.Compare(x.item.slot.Number, y.item.slot.Number)
	})
	for i, s := range items {
		healthy[i] = s.item
	}
}

func rendezvousScore(seed [32]byte, envName string) [32]byte {
	h := sha256.New()
	h.Write(seed[:])
	h.Write([]byte{0})
	h.Write([]byte(envName))
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func (p *Pool) recordOutcome(a attemptSlot, outcome health.Outcome) {
	now := p.now()
	var ev *Event

	p.mu.Lock()
	st := &p.slots[a.index]
	if st.phase == breakerProbing {
		if a.probeTag != 0 && a.probeTag == st.opens {
			switch {
			case outcome == health.OK:
				st.phase = breakerClosed
				st.streak = 0
				st.recent = [recentOutcomes]recorded{}
				st.next = 0
				st.until = time.Time{}
				st.wait = 0
				ev = &Event{Kind: EventCircuitClose, BaseEnv: p.baseEnv, KeyEnv: st.slot.EnvName, Outcome: outcome}
			case tripsKeyBreaker(outcome):
				st.record(recorded{at: now, failed: true})
				st.streak++
				if st.wait == 0 {
					st.wait = initialBackoff(outcome)
				} else {
					st.wait = min(2*st.wait, maxBackoff)
				}
				st.opens++
				st.phase = breakerOpen
				st.until = now.Add(st.wait)
				ev = &Event{Kind: EventCircuitOpen, BaseEnv: p.baseEnv, KeyEnv: st.slot.EnvName, Outcome: outcome, Backoff: st.wait}
			}
		}
		p.mu.Unlock()
		p.emit(ev)
		return
	}

	switch {
	case outcome == health.OK && st.phase == breakerClosed:
		st.record(recorded{at: now, failed: false})
		st.streak = 0
	case outcome == health.OK && st.phase == breakerOpen && a.fallback:
		st.phase = breakerClosed
		st.streak = 0
		st.recent = [recentOutcomes]recorded{}
		st.next = 0
		st.until = time.Time{}
		st.wait = 0
		ev = &Event{Kind: EventCircuitClose, BaseEnv: p.baseEnv, KeyEnv: st.slot.EnvName, Outcome: outcome}
	case !tripsKeyBreaker(outcome):
	default:
		st.record(recorded{at: now, failed: true})
		st.streak++
		if st.phase == breakerClosed {
			if outcome == health.UpstreamUnavailable || outcome == health.UpstreamQuota || st.streak >= faultStreakThreshold || st.faultsWithin(now) >= faultWindowThreshold {
				st.wait = initialBackoff(outcome)
				st.opens++
				st.phase = breakerOpen
				st.until = now.Add(st.wait)
				ev = &Event{Kind: EventCircuitOpen, BaseEnv: p.baseEnv, KeyEnv: st.slot.EnvName, Outcome: outcome, Backoff: st.wait}
			}
		}
	}
	p.mu.Unlock()
	p.emit(ev)
}

func (p *Pool) emit(ev *Event) {
	if ev != nil && p.observe != nil {
		p.observe(*ev)
	}
}

func (st *slotState) record(r recorded) {
	st.recent[st.next] = r
	st.next = (st.next + 1) % recentOutcomes
}

func (st *slotState) faultsWithin(now time.Time) int {
	n := 0
	for _, r := range st.recent {
		if r.failed && now.Sub(r.at) <= faultWindow {
			n++
		}
	}
	return n
}

var keyBreakerOutcomes = map[health.Outcome]bool{
	health.UpstreamUnavailable: true,
	health.UpstreamQuota:       true,
	health.UpstreamBusy:        true,
	health.UpstreamError:       true,
	health.Unreachable:         true,
	health.Stalled:             true,
	health.MidstreamBreak:      true,
	health.Malformed:           true,
}

var keyFailoverOutcomes = map[health.Outcome]bool{
	health.UpstreamBusy:        true,
	health.UpstreamUnavailable: true,
	health.UpstreamQuota:       true,
	health.UpstreamError:       true,
	health.Unreachable:         true,
	health.Stalled:             true,
}

func tripsKeyBreaker(o health.Outcome) bool { return keyBreakerOutcomes[o] }

func failsOverKey(o health.Outcome) bool { return keyFailoverOutcomes[o] }

func initialBackoff(o health.Outcome) time.Duration {
	if o == health.UpstreamUnavailable || o == health.UpstreamQuota {
		return unavailableInitialBackoff
	}
	return faultInitialBackoff
}
