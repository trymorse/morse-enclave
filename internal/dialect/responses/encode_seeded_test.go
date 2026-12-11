package responses

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"morse/backend/internal/chat"
	"morse/backend/internal/dialect"
)

func encodeSeededStream(t *testing.T, rng *rand.Rand, seed int) []dialect.Event {
	t.Helper()
	toolName := fmt.Sprintf("patch_%d", seed)
	reqBody := fmt.Sprintf(`{"model":"m-%d","input":"hi","stream":true,"tools":[{"type":"custom","name":%q}]}`, seed, toolName)
	req, err := Dialect.Decode([]byte(reqBody), func(string) bool { return false })
	if err != nil {
		t.Fatalf("seed %d: decode: %v", seed, err)
	}
	enc, ok := req.Reply().(*encoder)
	if !ok {
		t.Fatalf("seed %d: unexpected encoder type", seed)
	}
	at := time.Unix(1_800_000_000+int64(seed*60), 0)
	enc.now = func() time.Time { return at }

	var evs []dialect.Event
	if seed%2 == 0 {
		chunk1 := fmt.Sprintf(`{"choices":[{"index":0,"delta":{"reasoning_content":"r%d"}}]}`, rng.IntN(1000))
		evs = append(evs, enc.Chunk(chat.NewChunk([]byte(chunk1)))...)
		at = at.Add(pingAfter + time.Second)
		chunk2 := fmt.Sprintf(`{"choices":[{"index":0,"delta":{"reasoning_content":"r%d"}}]}`, rng.IntN(1000))
		evs = append(evs, enc.Chunk(chat.NewChunk([]byte(chunk2)))...)
	} else {
		start := fmt.Sprintf(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c%d","function":{"name":%q,"arguments":""}}]}}]}`, seed, toolName)
		evs = append(evs, enc.Chunk(chat.NewChunk([]byte(start)))...)
		at = at.Add(pingAfter + time.Second)
		arg := fmt.Sprintf(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"part-%d"}}]}}]}`, rng.IntN(1000))
		evs = append(evs, enc.Chunk(chat.NewChunk([]byte(arg)))...)
	}
	return append(evs, enc.End(chat.Usage{PromptTokens: 10 + seed, CompletionTokens: 5 + seed}, nil)...)
}

func assertKeepaliveSequence(t *testing.T, seed int, evs []dialect.Event) {
	t.Helper()
	inProgress := 0
	for idx, ev := range evs {
		var decoded map[string]any
		if err := json.Unmarshal(ev.Data, &decoded); err != nil {
			t.Fatalf("seed %d: unmarshal event %d: %v", seed, idx, err)
		}
		if decoded["sequence_number"] != float64(idx) {
			t.Fatalf("seed %d: event %d sequence_number = %v, want %d", seed, idx, decoded["sequence_number"], idx)
		}
		if decoded["type"] == "response.in_progress" {
			inProgress++
		}
	}
	if inProgress < 2 {
		t.Fatalf("seed %d: expected keepalive response.in_progress, got %d", seed, inProgress)
	}
}

func TestSeededResponsesEncoderEmitsKeepalivesAndSequenceNumbers(t *testing.T) {
	rng := rand.New(rand.NewPCG(4272, 11))
	for i := range 24 {
		evs := encodeSeededStream(t, rng, i)
		assertKeepaliveSequence(t, i, evs)
	}
}
