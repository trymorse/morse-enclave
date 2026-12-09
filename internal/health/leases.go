package health

import (
	"sync/atomic"

	"morse/backend/internal/enum"
)

type Lease uint8

const (
	LeaseUnasked Lease = iota
	LeaseHit
	LeaseOff
	LeaseNoListener
	LeaseNotKey
	LeaseNotCredit
	LeaseNotInference
	LeaseSealedNonce
	LeaseNone
	LeaseExpired
	LeasePlanChanged
	LeaseLowFunds
	LeaseNoCalls
	LeaseNoSlot
	LeaseWarming
	LeaseCheckoutStanding
	LeaseCheckoutIneligible
	LeaseCheckoutCapacity
	LeaseCheckoutPaced
	LeaseCheckoutReplan
	LeaseCheckoutRefused
	LeaseCheckoutError
	leaseCount
)

var leaseNames = enum.Names[Lease]{
	LeaseHit: "hit", LeaseOff: "off", LeaseNoListener: "no_listener", LeaseNotKey: "not_key", LeaseNotCredit: "not_credit",
	LeaseNotInference: "not_inference", LeaseSealedNonce: "sealed_nonce", LeaseNone: "none", LeaseExpired: "expired",
	LeasePlanChanged: "plan_changed", LeaseLowFunds: "low_funds", LeaseNoCalls: "no_calls", LeaseNoSlot: "no_slot",
	LeaseWarming: "warming", LeaseCheckoutStanding: "checkout_standing", LeaseCheckoutIneligible: "checkout_ineligible",
	LeaseCheckoutCapacity: "checkout_at_capacity", LeaseCheckoutPaced: "checkout_paced", LeaseCheckoutReplan: "checkout_replan",
	LeaseCheckoutRefused: "checkout_refused", LeaseCheckoutError: "checkout_error",
}

func (l Lease) String() string { return leaseNames.String(l) }

func (l Lease) MarshalText() ([]byte, error) { return leaseNames.MarshalText(l) }

func (l *Lease) UnmarshalText(text []byte) error { return leaseNames.UnmarshalText(l, text) }

func Leases() []Lease { return leaseNames.Values() }

type LeaseCounts map[Lease]uint64

type leaseCounter [leaseCount]atomic.Uint64

func (c *leaseCounter) record(l Lease) {
	if l == LeaseUnasked {
		return
	}
	c[l].Add(1)
}

func (c *leaseCounter) drain() LeaseCounts {
	counts := LeaseCounts{}
	for _, l := range Leases() {
		if n := c[l].Swap(0); n > 0 {
			counts[l] = n
		}
	}
	return counts
}
