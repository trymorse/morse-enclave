package health

import (
	"slices"
	"testing"
	"time"

	"morse/backend/internal/catalog"
)

func TestRecorderCapturesExactCallTimesOnlyForOptedInMeters(t *testing.T) {
	now := time.Date(2026, 12, 1, 11, 47, 31, 0, time.UTC)
	r := NewRecorderAt(func() time.Time { return now })
	hosted := r.Meter(Key{Host: "3roo2aor-8182.thundercompute.net", Model: "thinkingmachines/inkling-2-mini-uncensored", Kind: catalog.KindChat})
	hosted.RecordCalls()
	other := r.Meter(Key{Host: "api.other.test", Model: "other/m", Kind: catalog.KindChat})

	hosted.Observe(Observation{Path: PathStream, Outcome: UpstreamBusy})
	other.Observe(Observation{Path: PathStream, Outcome: UpstreamBusy})
	now = now.Add(42 * time.Second)
	hosted.Observe(Observation{Path: PathBuffered, Outcome: OK, Malformed: true})

	got := r.DrainCalls()
	want := []CallEvent{
		{At: time.Date(2026, 12, 1, 11, 47, 31, 0, time.UTC), Host: "3roo2aor-8182.thundercompute.net", Model: "thinkingmachines/inkling-2-mini-uncensored", Path: PathStream, Outcome: UpstreamBusy},
		{At: time.Date(2026, 12, 1, 11, 48, 13, 0, time.UTC), Host: "3roo2aor-8182.thundercompute.net", Model: "thinkingmachines/inkling-2-mini-uncensored", Path: PathBuffered, Outcome: Malformed},
	}
	if !slices.Equal(got, want) {
		t.Errorf("DrainCalls = %+v, want %+v", got, want)
	}
	if again := r.DrainCalls(); len(again) != 0 {
		t.Errorf("second DrainCalls = %+v, want empty", again)
	}
}
