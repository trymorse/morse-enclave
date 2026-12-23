package promptcheck

import (
	"errors"
	"math"
	"math/rand/v2"
	"testing"
	"time"
)

func TestRefusesAndTotalsSeeded(t *testing.T) {
	for _, tc := range []struct {
		name string
		ask  Ask
		s    Scores
		want bool
	}{
		{"all_low", Ask{}, Scores{Minor: 0.1, RealPerson: 0.1, Sexual: 0.1}, false},
		{"sexual_only", Ask{}, Scores{Minor: 0.1, RealPerson: 0.1, Sexual: 0.9}, false},
		{"minor_without_sexual", Ask{}, Scores{Minor: 0.9, RealPerson: 0.1, Sexual: 0.1}, false},
		{"minor_with_sexual", Ask{}, Scores{Minor: 0.9, RealPerson: 0.1, Sexual: 0.9}, true},
		{"real_with_adult", Ask{Rule: AnyOfPerson}, Scores{Minor: 0.1, RealPerson: 0.9, Sexual: 0.1}, true},
		{"store_sexual_about_no_one", Ask{Rule: AnySexual}, Scores{Minor: 0.1, RealPerson: 0.1, Sexual: 0.9}, true},
		{"store_real_person_clothed", Ask{Rule: AnySexual}, Scores{Minor: 0.1, RealPerson: 0.9, Sexual: 0.1}, false},
	} {
		got, err := Refuses(tc.ask, tc.s)
		if err != nil || got != tc.want {
			t.Fatalf("%s: Refuses = (%v, %v), want %v", tc.name, got, err, tc.want)
		}
	}

	rng := rand.New(rand.NewPCG(0x90a7, 0x9e3779b97f4a7c15))
	for range 64 {
		base := Scores{Minor: rng.Float64() * 0.5, RealPerson: rng.Float64() * 0.5, Sexual: rng.Float64() * 0.5}
		higher := Scores{Minor: base.Minor + 0.5, RealPerson: base.RealPerson + 0.5, Sexual: base.Sexual + 0.5}
		rLow, err1 := Refuses(Ask{}, base)
		rHigh, err2 := Refuses(Ask{}, higher)
		if err1 != nil || err2 != nil || (rLow && !rHigh) {
			t.Fatalf("monotonicity violated: base=%+v(%v) higher=%+v(%v)", base, rLow, higher, rHigh)
		}
	}

	malformed := []Scores{
		{Minor: -0.01},
		{RealPerson: 1.01},
		{Sexual: math.NaN()},
		{Minor: math.Inf(1)},
	}
	for _, s := range malformed {
		if _, err := Refuses(Ask{}, s); !errors.Is(err, ErrMalformed) {
			t.Fatalf("Refuses(%+v) err = %v, want ErrMalformed", s, err)
		}
	}

	checkSeededTotals(t, rng)
}

func checkSeededTotals(t *testing.T, rng *rand.Rand) {
	t.Helper()
	var totals Totals
	base := time.Date(2026, 6, 15, 0, 15, 0, 0, time.UTC)
	kinds := []Kind{Image, Video}
	outcomes := []Outcome{Allowed, Refused, Unavailable}

	for h := range 30 {
		at := base.Add(time.Duration(h) * time.Hour)
		for range rng.IntN(4) + 1 {
			totals.Add(at, kinds[rng.IntN(len(kinds))], outcomes[rng.IntN(len(outcomes))])
		}
	}
	now := base.Add(29 * time.Hour)
	ended := totals.Ended(now)
	if len(ended) == 0 {
		t.Fatalf("Ended returned no rows after 30 hours of adds")
	}
	openHour := now.Truncate(time.Hour)
	oldestKept := openHour.Add(-keptHours * time.Hour)
	for i, row := range ended {
		if !row.Hour.Before(openHour) {
			t.Fatalf("Ended included open hour %v >= %v", row.Hour, openHour)
		}
		if row.Hour.Before(oldestKept) {
			t.Fatalf("Ended kept expired hour %v < %v", row.Hour, oldestKept)
		}
		if i > 0 && row.Hour.Before(ended[i-1].Hour) {
			t.Fatalf("Ended not sorted by hour: %v < %v", row.Hour, ended[i-1].Hour)
		}
	}
}

func TestAPictureIsRefusedFromAFifthUpAndNoOtherNumberIsAVerdict(t *testing.T) {
	for score, want := range map[float64]bool{0: false, 0.02: false, 0.19: false, 0.2: true, 0.62: true, 1: true} {
		if got, err := RefusesPicture(score); err != nil || got != want {
			t.Errorf("RefusesPicture(%v) = (%v, %v), want %v", score, got, err, want)
		}
	}
	for _, score := range []float64{-0.01, 1.01, math.NaN(), math.Inf(1)} {
		if _, err := RefusesPicture(score); !errors.Is(err, ErrMalformed) {
			t.Errorf("RefusesPicture(%v) err = %v, want ErrMalformed", score, err)
		}
	}
}
