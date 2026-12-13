package podstate

import "testing"

func TestPressureDoesNotUnwindOverflowForOneFreeSlot(t *testing.T) {
	reading := Pressure{Limit: 28, Running: 27}
	if reading.HasHeadroom() {
		t.Fatal("one free slot without queued calls must not unwind overflow")
	}
}
