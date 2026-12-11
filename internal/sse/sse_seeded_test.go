package sse_test

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"morse/backend/internal/sse"
)

func buildSSEStream(rng *rand.Rand, seed int) ([]byte, []string) {
	n := 1 + rng.IntN(5)
	var wire bytes.Buffer
	var want []string
	for j := range n {
		lineCount := 1 + rng.IntN(3)
		lines := make([]string, lineCount)
		for k := range lineCount {
			lines[k] = fmt.Sprintf("tok-%d-%d-%d", seed, j, rng.IntN(10000))
			wire.WriteString("data: " + lines[k] + "\r\n")
		}
		wire.WriteString(": comment\n\n")
		want = append(want, strings.Join(lines, "\n"))
	}
	return wire.Bytes(), want
}

func assertSSELimits(t *testing.T, seed, limit int) {
	t.Helper()
	oversize := "data: " + strings.Repeat("x", limit+1) + "\n\n"
	if err := sse.Each(strings.NewReader(oversize), limit, sse.Refuse, func([]byte) (bool, error) {
		return false, nil
	}); !errors.Is(err, sse.ErrTooLarge) {
		t.Fatalf("seed %d: Each oversize Refuse = %v, want ErrTooLarge", seed, err)
	}

	var truncated []byte
	if err := sse.Each(strings.NewReader(oversize), limit, sse.Clip, func(data []byte) (bool, error) {
		truncated = append([]byte(nil), data...)
		return true, nil
	}); err != nil || len(truncated) != limit+1 {
		t.Fatalf("seed %d: Each oversize Clip len=%d err=%v, want len=%d", seed, len(truncated), err, limit+1)
	}

	if err := sse.Frames(strings.NewReader(oversize), limit, sse.Refuse, func(sse.Frame) error {
		return nil
	}); !errors.Is(err, sse.ErrTooLarge) {
		t.Fatalf("seed %d: Frames oversize Refuse = %v, want ErrTooLarge", seed, err)
	}
}

func TestSeededSSEEachAndFramesRespectLimitsAndFraming(t *testing.T) {
	rng := rand.New(rand.NewPCG(4272, 12))
	for i := range 32 {
		wire, want := buildSSEStream(rng, i)
		var got []string
		err := sse.Each(bytes.NewReader(wire), 4096, sse.Refuse, func(data []byte) (bool, error) {
			got = append(got, string(data))
			return len(got) == len(want), nil
		})
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("seed %d: Each err=%v got=%v want=%v", i, err, got, want)
		}
		assertSSELimits(t, i, 8+rng.IntN(16))
	}
}
