// test-kind: Seeded input run for a parser or codec

package retryafter

import (
	"math"
	"math/rand/v2"
	"net/http"
	"strconv"
	"testing"
	"time"
)

func TestParseAndWaitSeeded(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x7e7a, 0x9e3779b97f4a7c15))
	base := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	for range 128 {
		now := base.Add(time.Duration(rng.IntN(86400)) * time.Second)
		checkSeededRetryAfter(t, rng, now)
	}
}

type retryWindow struct {
	now      time.Time
	fallback time.Duration
	limit    time.Duration
}

func checkSeededRetryAfter(t *testing.T, rng *rand.Rand, now time.Time) {
	t.Helper()
	pad := []string{"", " ", "\t"}[rng.IntN(3)]
	w := retryWindow{
		now:      now,
		limit:    time.Duration(rng.IntN(600)+1) * time.Second,
		fallback: time.Duration(rng.IntN(300)+1) * time.Second,
	}
	switch rng.IntN(6) {
	case 0:
		checkPositiveSeconds(t, rng, pad, w)
	case 1:
		checkNegativeSeconds(t, rng, w)
	case 2:
		checkOverflowSeconds(t, rng, w)
	case 3:
		delta := time.Duration(rng.IntN(3600)) * time.Second
		raw := pad + now.Add(delta).UTC().Format(http.TimeFormat) + pad
		if d, ok := Parse(raw, now); !ok || d != delta {
			t.Fatalf("future date Parse(%q) = (%v, %v), want (%v, true)", raw, d, ok, delta)
		}
	case 4:
		delta := time.Duration(rng.IntN(3600)+1) * time.Second
		raw := now.Add(-delta).UTC().Format(http.TimeFormat)
		if d, ok := Parse(raw, now); !ok || d != 0 {
			t.Fatalf("past date Parse(%q) = (%v, %v), want (0, true)", raw, d, ok)
		}
	default:
		bad := []string{"", "abc", "12.5", "not-a-date"}[rng.IntN(4)]
		if d, ok := Parse(bad, now); ok || d != 0 {
			t.Fatalf("bad Parse(%q) = (%v, %v), want (0, false)", bad, d, ok)
		}
	}
}

func checkPositiveSeconds(t *testing.T, rng *rand.Rand, pad string, w retryWindow) {
	t.Helper()
	secs := rng.Int64N(3600)
	raw := pad + strconv.FormatInt(secs, 10) + pad
	d, ok := Parse(raw, w.now)
	if !ok || d != time.Duration(secs)*time.Second {
		t.Fatalf("Parse(%q) = (%v, %v)", raw, d, ok)
	}
	if got := Wait(raw, w.now, w.fallback, w.limit); got != min(d, w.limit) {
		t.Fatalf("Wait(%q) = %v, want %v", raw, got, min(d, w.limit))
	}
}

func checkNegativeSeconds(t *testing.T, rng *rand.Rand, w retryWindow) {
	t.Helper()
	raw := strconv.FormatInt(-(rng.Int64N(1000) + 1), 10)
	if d, ok := Parse(raw, w.now); ok || d != 0 {
		t.Fatalf("negative Parse(%q) = (%v, %v), want (0, false)", raw, d, ok)
	}
	if got := Wait(raw, w.now, w.fallback, w.limit); got != min(w.fallback, w.limit) {
		t.Fatalf("Wait(%q) = %v, want %v", raw, got, min(w.fallback, w.limit))
	}
}

func checkOverflowSeconds(t *testing.T, rng *rand.Rand, w retryWindow) {
	t.Helper()
	raw := strconv.FormatInt(int64(math.MaxInt64/time.Second)+rng.Int64N(1000)+1, 10)
	if d, ok := Parse(raw, w.now); !ok || d != math.MaxInt64 {
		t.Fatalf("overflow Parse(%q) = (%v, %v), want (MaxInt64, true)", raw, d, ok)
	}
	if got := Wait(raw, w.now, w.fallback, w.limit); got != w.limit {
		t.Fatalf("Wait(%q) = %v, want limit %v", raw, got, w.limit)
	}
}
