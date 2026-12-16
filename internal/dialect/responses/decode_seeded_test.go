package responses

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"runtime"
	"strings"
	"testing"
)

func allocatedBy(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func buildSeededReasoningBody(rng *rand.Rand, count int, includeReasoning, includeCalls bool) ([]byte, string, int) {
	var body bytes.Buffer
	var want strings.Builder
	body.WriteString(`{"model":"glm-5.3","input":[`)
	calls := 0
	for i := range count {
		if i > 0 {
			body.WriteByte(',')
		}
		if includeReasoning {
			piece := fmt.Sprintf("thought-%05d-%08x ", i, rng.Uint32())
			want.WriteString(piece)
			if i%2 == 0 {
				fmt.Fprintf(&body, `{"type":"reasoning","summary":[{"type":"summary_text","text":%q}]}`, piece)
			} else {
				fmt.Fprintf(&body, `{"type":"reasoning","content":[{"type":"reasoning_text","text":%q}]}`, piece)
			}
			if includeCalls {
				body.WriteByte(',')
			}
		}
		if includeCalls {
			calls++
			fmt.Fprintf(&body, `{"type":"function_call","call_id":"call_%d","name":"f","arguments":"{}"}`, i)
		}
	}
	if !includeCalls {
		body.WriteString(`,{"type":"message","role":"assistant","content":[{"type":"output_text","text":"done"}]}`)
	}
	body.WriteString(`]}`)
	return body.Bytes(), want.String(), calls
}

// why: decoding tens of thousands of reasoning or function_call items must allocate linearly in body size.
func TestSeededLargeReasoningPayloadsDecodeLinearly(t *testing.T) {
	const maxAllocMultiple = 64
	cases := []struct {
		name             string
		seed             uint64
		count            int
		includeReasoning bool
		includeCalls     bool
	}{
		{"consecutive_reasoning", 1, 20000, true, false},
		{"alternating_reasoning_and_calls", 2, 10000, true, true},
		{"consecutive_function_calls", 3, 20000, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rng := rand.New(rand.NewPCG(tc.seed, 1))
			raw, wantThought, wantCalls := buildSeededReasoningBody(rng, tc.count, tc.includeReasoning, tc.includeCalls)
			var gotBody []byte
			var decodeErr error
			alloc := allocatedBy(func() {
				d, err := Decode(raw, func(string) bool { return true })
				decodeErr = err
				gotBody = d.Body
			})
			if decodeErr != nil {
				t.Fatalf("Decode: %v", decodeErr)
			}
			limit := uint64(len(raw)) * maxAllocMultiple
			t.Logf("body=%d bytes alloc=%d bytes (%.2fx)", len(raw), alloc, float64(alloc)/float64(len(raw)))
			if alloc > limit {
				t.Errorf("Decode allocated %d bytes for a %d-byte body (%.1fx), want <= %dx (%d bytes)",
					alloc, len(raw), float64(alloc)/float64(len(raw)), maxAllocMultiple, limit)
			}
			assertDecodedAssistant(t, gotBody, wantThought, wantCalls)
		})
	}
}

func assertDecodedAssistant(t *testing.T, body []byte, wantThought string, wantCalls int) {
	t.Helper()
	var parsed struct {
		Messages []struct {
			Role             string            `json:"role"`
			ReasoningContent string            `json:"reasoning_content"`
			ToolCalls        []json.RawMessage `json:"tool_calls"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("unmarshal decoded chat body: %v", err)
	}
	if len(parsed.Messages) != 1 || parsed.Messages[0].Role != "assistant" {
		t.Fatalf("got %d messages, want 1 assistant message", len(parsed.Messages))
	}
	if parsed.Messages[0].ReasoningContent != wantThought {
		t.Errorf("reasoning_content length = %d, want %d", len(parsed.Messages[0].ReasoningContent), len(wantThought))
	}
	if len(parsed.Messages[0].ToolCalls) != wantCalls {
		t.Errorf("tool_calls count = %d, want %d", len(parsed.Messages[0].ToolCalls), wantCalls)
	}
}
