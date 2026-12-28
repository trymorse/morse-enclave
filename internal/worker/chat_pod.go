package worker

import (
	"cmp"
	"context"
	"slices"

	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
	"morse/backend/internal/health"
	"morse/backend/internal/podstate"
)

// attempt is the call on r. Only the last endpoint waits out a busy refusal, and only one whose hedge has no next
// endpoint to go to hedges in place.
func (o *openedChat) attempt(r chatRoute, g ChatGrant, last, hedgesInPlace bool) attempt {
	c := o.call
	if o.protocol.scheme == nil {
		c.Request = o.candidateRequest()
	}
	c.RouteEffort, c.Efforts, c.OutputLimit = r.DefaultReasoningEffort, r.ReasoningEfforts, r.clamp(g.OutputLimit, o.asked)
	c.CacheKey, c.CacheSalt, c.Pod = o.cacheKey(r, g), g.CacheSalt, g.Pods[r.endpoint]
	support, schedules := g.PodScheduling.supportFor(r.endpoint)
	c.WaitOnPod = schedules && support.AcceptsWaitField && (last || g.PodScheduling.KeepOnPod)
	c.Lane = g.PodScheduling.Lane
	c.YieldsSlot = g.YieldsSlot
	c.ValueHandBack = g.ValueHandBack
	c = o.withPodDefaults(r, g, c)
	if r.lastResort() {
		c.Settings = slices.DeleteFunc(slices.Clone(c.Settings), func(name string) bool { return slices.Contains(r.sentWithout, name) })
	}
	a := attempt{route: r, call: c, promptBound: g.PromptBound, veil: o.veil.reply(), usageCost: o.usageCost(g)}
	a.waitsPodOnly = g.PodScheduling.PodOnly && c.WaitOnPod
	a.endsOnHandBack = a.waitsPodOnly || g.PodScheduling.EndsOnHandBack && r.UltraPod
	a.skipHandBack = a.endsOnHandBack || schedules && !last && !g.PodScheduling.KeepOnPod
	if last {
		a.waits = r.Upstream.busyWaits()
	}
	h := r.hedge(c)
	a.stallAfter = h.Stall(o.promptTokens())
	if a.waitsPodOnly && a.stallAfter > 0 {
		a.stallAfter += podstate.QueueWait
	}
	if hedgesInPlace && !schedules {
		a.hedgeAfter = h.Wait(o.promptTokens())
	}
	return a
}

func (g PodGrant) supportFor(endpoint catalog.EndpointID) (ScheduledPod, bool) {
	for _, p := range g.Supported {
		if p.Endpoint == endpoint {
			return p, true
		}
	}
	return ScheduledPod{}, false
}

func pressureOfAttempt(ctx context.Context, a attempt) (context.Context, func() *podstate.Pressure) {
	if a.route.UltraPod {
		return podstate.Track(ctx)
	}
	return ctx, func() *podstate.Pressure { return nil }
}

func setMeasuredEffort(m *Measured, plaintext bool, call chat.Call) {
	if !plaintext {
		return
	}
	m.EffortAsked = cmp.Or(call.AskedEffort(), health.UltraEffortUnset)
	if forwarded, ok := call.ForwardedEffort(); ok {
		m.EffortForwarded = forwarded
		return
	}
	m.EffortForwarded = health.UltraEffortUnset
}
