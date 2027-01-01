package vendors

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"time"

	"morse/backend/internal/attestation"
	"morse/backend/internal/attested"
	"morse/backend/internal/attester"
	"morse/backend/internal/morsetee"
	"morse/backend/internal/tee"
	"morse/backend/internal/tinfoil"
)

type Gates struct {
	deps        tee.Deps
	gates       map[tee.Scope]gateEntry
	unpinned    *attested.UnpinnedReleases
	morseEvents *morsetee.EventLog
}

type gateEntry struct {
	gate  tee.Gate
	route string
	up    attester.Upstream
}

func NewGates(base *http.Transport, unpinned *http.Client, policy attestation.Policy, observe func(attested.Event)) *Gates {
	return &Gates{
		deps:        tee.Deps{Base: base, Unpinned: unpinned, Policy: policy, Observe: observe, MorseEnabled: func() bool { return true }},
		gates:       map[tee.Scope]gateEntry{},
		unpinned:    attested.NewUnpinnedReleases(time.Now),
		morseEvents: morsetee.NewEventLog(morsetee.MaxBufferedEvents),
	}
}

func (gs *Gates) WithLists(observe func(tinfoil.ListEvent)) *Gates {
	gs.deps.Lists = observe
	return gs
}

func (gs *Gates) WithMorseHosts(hosts []morsetee.HostConfig) *Gates {
	gs.deps.MorseHosts = hosts
	return gs
}

func (gs *Gates) CheckPhalaServers(s tee.PhalaServers) {
	gs.deps.PhalaServers = &s
}

func Pinned(set attestation.VendorSet) func(vendor, field, release string) bool {
	return func(vendor, field, release string) bool {
		switch vendor {
		case attester.Phala.Name:
			return set.Phala.Lists(field, release)
		case attester.Near.Name:
			return set.Near.Lists(field, release)
		case attester.Tinfoil.Name:
			return set.Tinfoil.Lists(field, release)
		case attester.Morse.Name:
			return attestation.ActiveMorsePins().Pins.Lists(field, release)
		}
		return false
	}
}

func (gs *Gates) Unpinned() []attested.UnpinnedRelease {
	if gs == nil {
		return nil
	}
	seen := gs.unpinned.Seen()
	listed := Pinned(attestation.Vendors())
	for i, r := range seen {
		seen[i].Listed = listed(r.Vendor, r.Field, r.Release)
	}
	return seen
}

func (gs *Gates) TakeMorseHostEvents(epoch string, ack uint64) morsetee.EventBatch {
	if gs == nil {
		return morsetee.EventBatch{}
	}
	return gs.morseEvents.Take(epoch, ack)
}

func (gs *Gates) observedBy(by *attester.Vendor) tee.Deps {
	deps := gs.deps
	deps.Observe = func(ev attested.Event) {
		gs.unpinned.Observe(by.Name, ev)
		if gs.deps.Observe != nil {
			gs.deps.Observe(ev)
		}
	}
	prevMorse := gs.deps.MorseObserve
	deps.MorseObserve = func(ev morsetee.Event) {
		gs.morseEvents.Record(ev)
		if prevMorse != nil {
			prevMorse(ev)
		}
	}
	return deps
}

func (gs *Gates) gate(route string, by *attester.Vendor, up attester.Upstream) (tee.Gate, error) {
	v := tee.Of(by)
	scope := v.Scope(up)
	first, ok := gs.gates[scope]
	if !ok {
		first = gateEntry{gate: newGate(v, by, up, gs.observedBy(by)), route: route, up: up}
		gs.gates[scope] = first
	}
	if err := v.Share(first.up, up); err != nil {
		return nil, fmt.Errorf("routes %q and %q %w", first.route, route, err)
	}
	return first.gate, nil
}

// A relay builds no gates, so a nil set runs and lists nothing.
func (gs *Gates) Run(ctx context.Context) {
	if gs == nil {
		return
	}
	for _, g := range gs.gates {
		go g.gate.Run(ctx)
	}
}

func (gs *Gates) MorseHosts() bool {
	return slices.ContainsFunc(gs.Scopes(), func(s tee.Scope) bool { return s.Vendor == attester.Morse })
}

func (gs *Gates) Scopes() []tee.Scope {
	if gs == nil {
		return nil
	}
	scopes := make([]tee.Scope, 0, len(gs.gates))
	for scope := range gs.gates {
		scopes = append(scopes, scope)
	}
	return scopes
}

// Wake has every gate verify again soon: the vendor pins changed, so an endpoint refused on an anchor may now pass.
func (gs *Gates) Wake() {
	if gs == nil {
		return
	}
	for _, g := range gs.gates {
		g.gate.Wake()
	}
}
