package worker

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"morse/backend/internal/billing/measure"
	"morse/backend/internal/chat"
	"morse/backend/internal/health"
	"morse/backend/internal/morsereceipt"
	"morse/backend/internal/podstate"
	"morse/backend/internal/upstream"
)

// A leg is one endpoint's try in a walk. It writes through its own writer, which reaches the client only once the leg
// claims the reply.
type leg struct {
	// at is the endpoint's place in the grant.
	at     int
	a      attempt
	rw     *replyWriter
	opened time.Time
	hedge  *time.Timer
	// silent is set once the leg has been silent for its hedge wait, after which the next endpoint may race it.
	silent              bool
	role                LegRole
	clock               *upstream.CallClock
	tlsSPKI             atomic.Pointer[string]
	ended               time.Time
	retried, selfHedged bool
}

const (
	aloneRetryWait   = time.Second
	aloneRetryWithin = 10 * time.Second
)

// why: Phala refuses a 2.1 request it has seen, so a resend would fail as a replay and hide the first failure; the
// single-endpoint retry therefore skips a 2.1 chat.
var retriesAlone = map[health.Outcome]bool{health.UpstreamError: true, health.Unreachable: true}

type legEnd struct {
	*leg
	got served
	e   measure.Evidence
	m   Measured
	// panicked is what the try panicked with. The walk raises it again when the try had begun the client's reply or no
	// other try answered, and reports it otherwise.
	panicked any
}

// walk tries the granted endpoints in order. It moves to the next when a try fails over before the client's first
// byte, and also when a streamed try has been silent for its hedge wait: the next endpoint's call then races it, and
// the first to write serves the client. At most two endpoints run at once. The walk ends once the serving try does, or
// once a try ends with an outcome that stands while no earlier endpoint's try is still running, as it would have ended
// with no race. A try left running loses the reply and runs on to its first chunk, which ends it unreported, or to its
// failure, which Late yields: a stalled host's try ends at its stall deadline, so the host's breaker hears of the
// stall even when another endpoint answered the chat. An endpoint with no next that can race it hedges with a second
// call to itself, as the last one does.
// why: MORS-2780. A try left running once another holds the reply sends no hedge, retry or other request
// (upstream.WithRace), so the vendor is not paid for a call the client can never see.
func (o *openedChat) walk(ctx context.Context, w *InProcess, granted []chatRoute, g ChatGrant, rw *replyWriter, receiptID string) legEnd {
	var claim atomic.Pointer[leg]
	silent := make(chan *leg, len(granted)+len(o.slotBackups))
	ended := make(chan legEnd, len(granted)+len(o.slotBackups))
	opened := time.Now()
	var flying []*leg
	var won, stood, panicked *legEnd
	var failed []legEnd
	next, retries, hedges := 0, 0, 0
	retriedAlone := false
	slotRefusedOnly := true
	priorRefused := false
	// why: a last resort drops a setting the chat asked for, so it waits for the routes before it to fail and never
	// races one that is only silent.
	races := func(i int) bool {
		return g.PodScheduling.IsZero() && i < len(granted) && !granted[i].lastResort() && !o.givesLess(granted, i, g) && granted[i].hedge(o.call).Races()
	}
	oneTier := singleTier(granted)
	if oneTier {
		rw.Header().Set(HeaderTier, granted[0].tier.String())
	}
	if len(o.droppedParameters) > 0 {
		rw.Header().Set(HeaderDroppedParameters, strings.Join(o.droppedParameters, ", "))
	}
	if o.successor != "" {
		rw.Header().Set(HeaderModelSuccessor, o.successor)
	}
	if o.fallbackFrom != "" {
		rw.Header().Set(HeaderFallbackUsed, "true")
		rw.Header().Set(HeaderFallbackFrom, o.fallbackFrom)
	}
	if receiptID != "" {
		rw.Header().Set(morsereceipt.HeaderReceiptID, receiptID)
		rw.enableBodyHash()
	}
	stopPrefill := func() {}
	// why: pause prefill keepalives while a backup model could still take over, so a slow-failing candidate does not commit its X-Tier or receipt headers before failover.
	// A pod's hand-back that ends the call likewise needs the reply unsent, so the relay can still answer it 429.
	if oneTier && !g.DeferRefusal && !g.PodScheduling.PodOnly && !g.PodScheduling.EndsOnHandBack && o.call.Stream && o.protocol.scheme == nil && w.keepaliveEvery > 0 {
		stopPrefill = startPrefillKeepAlive(ctx, rw, &claim, w.keepaliveEvery)
	}
	defer stopPrefill()
	var legs []*leg
	start := func(role LegRole) {
		i := next
		next++
		h := granted[i].hedge(o.call)
		away := races(i + 1)
		own := g
		own.YieldsSlot = g.YieldsSlot && vendorAhead(granted, i)
		l := &leg{at: i, a: o.attempt(granted[i], own, i == len(granted)-1, !away), opened: time.Now(), role: role}
		l.rw = claiming(rw, l.opened, func() bool { return claim.CompareAndSwap(nil, l) || claim.Load() == l })
		legs = append(legs, l)
		tryCtx := upstream.WithRace(ctx, func() bool { held := claim.Load(); return held != nil && held != l })
		if priorRefused {
			tryCtx = chat.WithPriorRequestRefused(tryCtx)
		}
		if o.call.Stream {
			l.clock = new(upstream.CallClock)
			tryCtx = upstream.WithCallClock(tryCtx, l.clock)
		}
		l.rw.Header().Set(HeaderTier, l.a.route.tier.String())
		if l.a.route.lastResort() {
			l.rw.Header().Set(HeaderDroppedParameters, strings.Join(slices.Concat(o.droppedParameters, l.a.route.sentWithout), ", "))
		}
		if receiptID != "" {
			tryCtx = upstream.WithPeerSPKI(tryCtx, func(spki string) {
				l.tlsSPKI.Store(&spki)
			})
		}
		// why: our own GPU hosts send no notices.
		requestsEnded := func() {}
		if !l.a.route.UltraPod {
			requestsEnded = o.requests.try()
			tryCtx = o.requests.under(tryCtx, l.a.route.endpoint)
		}
		if wait := h.Wait(o.promptTokens()); away && wait > 0 {
			l.hedge = time.AfterFunc(wait, func() { silent <- l })
		}
		flying = append(flying, l)
		go func() {
			end := legEnd{leg: l}
			defer func() {
				end.panicked = recover()
				l.ended = time.Now()
				requestsEnded()
				ended <- end
			}()
			end.got, end.e, end.m = o.try(tryCtx, w, l.a, g, l.rw)
			l.retried, l.selfHedged = end.m.Health.Retries > 0, end.m.Health.Hedges > 0
		}()
	}
	start(RolePrimary)
	// answered says the walk has its answer: a try served, or one stands that no earlier try can overtake and that now
	// holds the reply, so a try left running can no longer write to the client.
	answered := func() bool {
		if won != nil {
			return true
		}
		return stood != nil && !slices.ContainsFunc(flying, func(l *leg) bool { return l.at < stood.at }) &&
			(claim.CompareAndSwap(nil, stood.leg) || claim.Load() == stood.leg)
	}
	for len(flying) > 0 && !answered() {
		select {
		case l := <-silent:
			l.silent = true
		case end := <-ended:
			flying = slices.DeleteFunc(flying, func(l *leg) bool { return l == end.leg })
			if end.hedge != nil {
				end.hedge.Stop()
			}
			retries, hedges = retries+end.m.Health.Retries, hedges+end.m.Health.Hedges
			switch {
			case end.panicked != nil:
				panicked = cmp.Or(panicked, &end)
			case end.rw.phase().holdsTheReply():
				won = &end
			case end.rw.phase() == lost:
			case end.failedOver():
				failed = append(failed, end)
				priorRefused = priorRefused || end.m.Health.RequestRefused
				slotRefusedOnly = slotRefusedOnly && errors.Is(end.got.callErr, podstate.ErrSlotRefused)
				if g.RetryAlone && !isV21(o.protocol.params) && len(granted) == 1 && !retriedAlone && retriesAlone[health.RetryOutcome(end.got.callErr, end.m.Health.Outcome)] && time.Since(end.opened) < aloneRetryWithin {
					retriedAlone = true
					select {
					case <-time.After(w.retryAloneWait):
						next = 0
					case <-ctx.Done():
					}
				}
			case stood == nil || end.at < stood.at:
				stood = &end
			}
		}
		switch {
		case claim.Load() == nil && stood == nil && panicked == nil && len(flying) == 0 && next == len(granted) && slotRefusedOnly && len(o.slotBackups) > 0:
			granted, o.slotBackups = append(slices.Clip(granted), o.slotBackups...), nil
			retries++
			start(RoleFailover)
		case claim.Load() != nil, stood != nil, panicked != nil, next == len(granted):
		case len(flying) == 0:
			retries++
			start(RoleFailover)
		case len(flying) == 1 && flying[0].silent && races(next):
			hedges++
			start(RoleHedge)
		}
	}
	final := cmp.Or(won, stood)
	if panicked != nil {
		if final == nil || panicked.rw.phase().holdsTheReply() {
			panic(panicked.panicked)
		}
		w.reports.Failed(string(panicked.a.route.endpoint), fmt.Errorf("worker: a try panicked while another answered: %v", panicked.panicked))
	}
	if final == nil {
		final, failed = &failed[len(failed)-1], failed[:len(failed)-1]
	}
	priorRefused = priorRefused || final.m.Health.RequestRefused
	if priorRefused {
		promoteSchemaBusy(&final.m.Health)
	}
	m := &final.m
	if o.call.Stream {
		m.Timing = cmp.Or(m.Timing, new(RunTiming))
		m.Timing.Queued = max(opened.Sub(o.runStart)-o.veilTook, 0)
		m.Timing.Legs = timedLegs(legs, flying, final, time.Now())
	}
	for _, f := range failed {
		obs := f.m.Health
		if priorRefused {
			promoteSchemaBusy(&obs)
		}
		m.FailedOver = append(m.FailedOver, Try{Endpoint: f.a.route.endpoint, Health: obs})
	}
	m.Health.Retries, m.Health.Hedges = retries, hedges
	if m.Health.TTFT > 0 {
		m.VendorWait = final.opened.Sub(opened) + m.Health.TTFT
	}
	if len(flying) > 0 {
		m.Late, m.Lingers = lingering(w.reports, ended, len(flying), priorRefused), true
	}
	return *final
}

// why: the relay checked only the GPU hosts before the first vendor, and only for that vendor's health, so a host tried
// after a vendor failed must neither get the yield mark nor turn the chat away.
func vendorAhead(granted []chatRoute, i int) bool {
	return i < slices.IndexFunc(granted, func(r chatRoute) bool { return !r.UltraPod })
}

func (o *openedChat) givesLess(granted []chatRoute, i int, g ChatGrant) bool {
	return o.asked > 0 && slices.ContainsFunc(granted[:i], func(r chatRoute) bool {
		return r.clamp(g.OutputLimit, o.asked) > granted[i].clamp(g.OutputLimit, o.asked)
	})
}

func (e legEnd) failedOver() bool {
	return e.m.Health.Outcome.FailsOver() && !brokeSeal(e.got.callErr) && !errors.Is(e.got.callErr, chat.ErrSentOnce) &&
		!e.a.handedBack(e.got.callErr)
}

func (a attempt) handedBack(err error) bool { return a.endsOnHandBack && podstate.HandedBack(err) }

// why: a pod-only wait answers its own hand-back with the pod's 429; any other hand-back that ends the walk leaves the
// reply unsent for the relay, which judges the account heavy or light then.
func (a attempt) defersRefusal(g ChatGrant, err error) bool {
	if a.handedBack(err) {
		return !a.waitsPodOnly
	}
	return g.DeferRefusal
}

func singleTier(granted []chatRoute) bool {
	if len(granted) == 0 {
		return false
	}
	tier := granted[0].tier
	for _, r := range granted[1:] {
		if r.tier != tier {
			return false
		}
	}
	return true
}

func startPrefillKeepAlive(ctx context.Context, rw *replyWriter, claim *atomic.Pointer[leg], every time.Duration) func() {
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		timer := time.NewTimer(every)
		defer timer.Stop()
		for {
			select {
			case <-timer.C:
				if claim.Load() != nil || !rw.keepAlivePing() {
					return
				}
				timer.Reset(every)
			case <-done:
				return
			case <-ctx.Done():
				return
			}
		}
	}()
	return func() {
		close(done)
		<-stopped
	}
}

func promoteSchemaBusy(o *health.Observation) {
	if o.Outcome == health.UpstreamBusy && o.SchemaBusy {
		o.RequestRefused, o.SchemaBusy = true, false
	}
}

// lingering waits out the n tries an answered walk left running, yields each that failed over as it ends, and closes once
// all have ended. A try that panicked is reported, since no handler is left to raise it.
func lingering(reports Reporter, ended <-chan legEnd, n int, priorRefused bool) <-chan Try {
	late := make(chan Try, n)
	go func() {
		defer close(late)
		for range n {
			switch end := <-ended; {
			case end.panicked != nil:
				reports.Failed(string(end.a.route.endpoint), fmt.Errorf("worker: a try the walk left running panicked: %v", end.panicked))
			case end.rw.phase() != lost && end.failedOver():
				obs := end.m.Health
				if priorRefused {
					promoteSchemaBusy(&obs)
				}
				late <- Try{Endpoint: end.a.route.endpoint, Health: obs}
			}
		}
	}()
	return late
}

func timedLegs(legs, flying []*leg, final *legEnd, now time.Time) []Leg {
	timed := make([]Leg, 0, len(legs))
	for _, l := range legs {
		t := Leg{Endpoint: l.a.route.endpoint, Role: l.role, Won: l == final.leg && final.rw.phase().holdsTheReply()}
		running := slices.Contains(flying, l)
		switch {
		case running:
		case l.retried:
			t.Role = RoleRetry
		case l.selfHedged:
			t.Role = RoleSelfHedge
		}
		switch first := l.rw.firstByteAfter(); {
		case first > 0:
			t.FirstByte = first
		case running:
			t.Silent = now.Sub(l.opened)
		default:
			t.Silent = l.ended.Sub(l.opened)
		}
		if l.clock != nil {
			t.Call = l.clock.Times()
		}
		timed = append(timed, t)
	}
	return timed
}

func classifySchemaOverload(ctx context.Context, err error, h *health.Observation) {
	if !errors.As(err, new(chat.SchemaOverload)) || h.Outcome != health.UpstreamBusy {
		return
	}
	if chat.PriorRequestRefused(ctx) {
		h.RequestRefused = true
		return
	}
	h.SchemaBusy = true
}
