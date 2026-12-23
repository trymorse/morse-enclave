package sse_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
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

type chunkedReader struct {
	data []byte
	rng  *rand.Rand
	err  error
}

func (c *chunkedReader) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		if c.err != nil {
			return 0, c.err
		}
		return 0, io.EOF
	}
	step := min(len(p), len(c.data), 1+c.rng.IntN(17))
	n := copy(p, c.data[:step])
	c.data = c.data[n:]
	return n, nil
}

func TestSeededSSEPlainBodyCaptureDistinguishesPlainJSONFromCutStreams(t *testing.T) {
	t.Log("intent: sse.Each keeps a small plain JSON body without data lines as PlainBodyError wrapping ErrTruncated and leaves cut or non-JSON streams plain ErrTruncated (MORS-8525)")
	rng := rand.New(rand.NewPCG(8525, 1))
	const secret = "VENDOR-SECRET-8525"
	plainBodies := []string{
		`{"error":{"message":"` + secret + `","type":"server_error","code":500}}`,
		"  \r\n\t{\n  \"error\": {\n    \"message\": \"" + secret + "\",\n    \"code\": 500\n  }\n}\n",
		`[{"error":{"code":500,"message":"` + secret + `","status":"INTERNAL"}}]`,
	}
	for i, raw := range plainBodies {
		err := sse.Each(&chunkedReader{data: []byte(raw), rng: rng}, 1<<20, sse.Refuse, func([]byte) (bool, error) {
			t.Fatalf("plain[%d]: event callback ran on non-SSE body", i)
			return false, nil
		})
		plain, ok := errors.AsType[sse.PlainBodyError](err)
		if !ok || !errors.Is(err, sse.ErrTruncated) {
			t.Fatalf("plain[%d]: err = %T %v, want PlainBodyError wrapping ErrTruncated", i, err, err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("plain[%d]: Error() leaked body text: %s", i, err.Error())
		}
		if got, want := strings.TrimSpace(string(plain.Body)), strings.TrimSpace(raw); got != want {
			t.Fatalf("plain[%d]: body = %q, want %q", i, got, want)
		}
	}

	cutStreams := []struct {
		name  string
		body  string
		limit int
	}{
		{"empty", "", 4096},
		{"whitespace", "  \r\n\t ", 4096},
		{"keepalive comment", ": keepalive\n\n", 4096},
		{"event field without data", "event: message_start\n\n", 4096},
		{"html error", "<html>502 Bad Gateway</html>", 4096},
		{"cut after data", "data: {\"choices\":[]}\n\n", 4096},
		{"json line then data then cut", "{\"a\":1}\ndata: {\"choices\":[]}\n\n", 4096},
		{"json over limit", `{"error":{"message":"` + strings.Repeat("x", 64) + `"}}`, 32},
		{"json over plain cap", `{"error":{"message":"` + strings.Repeat("x", 70<<10) + `"}}`, 1 << 20},
	}
	for _, tc := range cutStreams {
		err := sse.Each(&chunkedReader{data: []byte(tc.body), rng: rng}, tc.limit, sse.Refuse, func([]byte) (bool, error) {
			return false, nil
		})
		if !errors.Is(err, sse.ErrTruncated) {
			t.Fatalf("%s: err = %v, want ErrTruncated", tc.name, err)
		}
		if _, isPlain := errors.AsType[sse.PlainBodyError](err); isPlain {
			t.Fatalf("%s: returned PlainBodyError, want plain ErrTruncated", tc.name)
		}
	}

	readErr := errors.New("connection reset")
	err := sse.Each(&chunkedReader{data: []byte(`{"error":`), rng: rng, err: readErr}, 4096, sse.Refuse, func([]byte) (bool, error) {
		return false, nil
	})
	if !errors.Is(err, readErr) || errors.Is(err, sse.ErrTruncated) {
		t.Fatalf("read error: got %v, want %v", err, readErr)
	}
}
