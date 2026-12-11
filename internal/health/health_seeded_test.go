package health

import (
	"math/rand/v2"
	"testing"
	"time"
)

func TestRecorderHistogramAndWindowSeeded(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x4ea1, 0x9e3779b97f4a7c15))
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	rec := NewRecorderAt(func() time.Time { return now })

	var nilRec *Recorder
	if nilRec.Drain() != nil || nilRec.DrainCalls() != nil {
		t.Fatalf("nil Recorder Drain/DrainCalls should be nil")
	}

	k1 := Key{Host: "h1", Model: "m/a"}
	m1 := rec.Meter(k1)
	m1.RecordCalls()
	recordSeededObservations(m1, rng)

	if calls := rec.DrainCalls(); len(calls) != 65 {
		t.Fatalf("DrainCalls len = %d, want 65", len(calls))
	}
	batch := rec.Drain()
	checkSeededBodySizes(t, batch)
	win := drainIntoWindow(t, batch)
	tally := win[k1]
	if tally.Replies != 64 || tally.Failed != 1 {
		t.Fatalf("window tally = %+v, want replies=64 failed=1", tally)
	}
	var merged Tally
	merged.Merge(*tally)
	merged.Merge(*tally)
	if merged.Replies != 128 || merged.Failed != 2 {
		t.Fatalf("merged tally = %+v, want replies=128 failed=2", merged)
	}
}

func recordSeededObservations(m *Meter, rng *rand.Rand) {
	for range 64 {
		ttft := time.Duration(rng.IntN(5000)+1) * time.Millisecond
		decode := time.Duration(rng.IntN(4000)+500) * time.Millisecond
		tokens := rng.IntN(200) + 40
		m.Observe(Observation{
			Path:         PathStream,
			Outcome:      OK,
			Duration:     ttft + decode,
			TTFT:         ttft,
			OutputTokens: tokens + MinDecodeTokens,
			Hedges:       rng.IntN(3),
			BodyBytes:    int64(rng.IntN(1<<20) + 1),
		})
	}
	m.Observe(Observation{Path: PathStream, Outcome: UpstreamError})
}

func checkSeededBodySizes(t *testing.T, batch Batch) {
	t.Helper()
	bodies := map[Outcome]uint64{}
	for _, row := range batch {
		for bound, n := range row.BodyBytes {
			if bound <= 0 || n == 0 {
				t.Fatalf("%s body size bucket %d holds %d, want a positive bound and count", row.Outcome, bound, n)
			}
			bodies[row.Outcome] += n
		}
	}
	if bodies[OK] != 64 || bodies[UpstreamError] != 0 {
		t.Fatalf("body sizes drained = %v, want 64 replies and no failed call", bodies)
	}
}

func drainIntoWindow(t *testing.T, batch Batch) Window {
	t.Helper()
	win := Window{}
	for _, row := range batch {
		win.Add(row.Key, row.Outcome, row.Requests, row.TTFT, row.DecodeRate)
		if row.TTFT.Total() > 0 && row.TTFT.QuantileAtLeast(0.5) > row.TTFT.Quantile(0.5) {
			t.Fatalf("QuantileAtLeast exceeded Quantile")
		}
		if row.DecodeRate.Total() > 0 && row.DecodeRate.Quantile(0.5) <= 0 {
			t.Fatalf("DecodeRate median <= 0")
		}
	}
	return win
}
