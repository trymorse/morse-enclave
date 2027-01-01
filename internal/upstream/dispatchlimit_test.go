// test-kind: Seeded and generated-input runs

package upstream

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func newTestDispatchLimit(t *testing.T) *DispatchLimit {
	t.Helper()
	used := filepath.Join(t.TempDir(), "dispatch.json.used")
	if err := os.WriteFile(used, []byte("0 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &DispatchLimit{
		Chats:                   2,
		Micros:                  10_000,
		BodyBytes:               4096,
		MaxTokens:               64,
		PromptMicrosPerMtok:     500_000,
		CompletionMicrosPerMtok: 3_000_000,
		used:                    used,
	}
}

func makeDispatchReq(t *testing.T, ctx context.Context, body string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://cloud-api.near.ai/v1/chat/completions", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestDispatchLimitBoundsVersion4EnvelopesByContextOutputLimit(t *testing.T) {
	t.Parallel()
	limit := newTestDispatchLimit(t)
	v3Body := `{"model":"Qwen/Qwen3.8-27B","messages":[{"role":"user","content":"ab"}],"max_tokens":64,"stream":true}`
	v4Body := `{"model":"Qwen/Qwen3.8-27B","encrypted_request":"deadbeef","stream":true}`

	if err := limit.reserve(makeDispatchReq(t, context.Background(), v3Body)); err != nil {
		t.Fatalf("v3 chat within budget: %v", err)
	}
	if err := limit.reserve(makeDispatchReq(t, WithOutputLimit(context.Background(), 64), v4Body)); err != nil {
		t.Fatalf("v4 chat within budget: %v", err)
	}
	chats, micros, err := readUsed(limit.used)
	if err != nil {
		t.Fatal(err)
	}
	wantMicros := ceilMicros(int64(len(v3Body)), limit.PromptMicrosPerMtok) + ceilMicros(64, limit.CompletionMicrosPerMtok) +
		ceilMicros(int64(len(v4Body)), limit.PromptMicrosPerMtok) + ceilMicros(64, limit.CompletionMicrosPerMtok)
	if chats != 2 || micros != wantMicros {
		t.Errorf("used = (%d, %d), want (2, %d)", chats, micros, wantMicros)
	}
	if err := limit.reserve(makeDispatchReq(t, WithOutputLimit(context.Background(), 16), v4Body)); !errors.Is(err, ErrDispatchLimit) {
		t.Errorf("third chat past 2-chat limit gave %v, want ErrDispatchLimit", err)
	}
	checkSeededVersion4Limits(t)
}

func checkSeededVersion4Limits(t *testing.T) {
	t.Helper()
	rng := rand.New(rand.NewPCG(9254, 4))
	for i := range 16 {
		n := 1 + rng.IntN(64)
		over := 65 + rng.IntN(128)
		blob := make([]byte, 8+rng.IntN(32))
		for j := range blob {
			blob[j] = byte(rng.IntN(256))
		}
		body := fmt.Sprintf(`{"model":"Qwen/Qwen3.8-27B","encrypted_request":%q,"stream":true}`, hex.EncodeToString(blob))
		limit := newTestDispatchLimit(t)
		if err := limit.reserve(makeDispatchReq(t, WithOutputLimit(context.Background(), n), body)); err != nil {
			t.Fatalf("seed %d (limit %d): %v", i, n, err)
		}
		if err := limit.reserve(makeDispatchReq(t, WithOutputLimit(context.Background(), over), body)); !errors.Is(err, ErrDispatchLimit) {
			t.Fatalf("seed %d (over %d): err = %v, want ErrDispatchLimit", i, over, err)
		}
	}
}

func TestDispatchLimitRefusesInvalidVersion4AndNonEnvelopedLimits(t *testing.T) {
	t.Parallel()
	const v4Body = `{"model":"Qwen/Qwen3.8-27B","encrypted_request":"deadbeef","stream":true}`
	cases := []struct {
		name string
		ctx  context.Context
		body string
	}{
		{"v4 without context output limit", context.Background(), v4Body},
		{"v4 with zero context output limit", WithOutputLimit(context.Background(), 0), v4Body},
		{"v4 with negative context output limit", WithOutputLimit(context.Background(), -1), v4Body},
		{"v4 past max_tokens budget", WithOutputLimit(context.Background(), 65), v4Body},
		{"v4 with explicit outer zero max_tokens", WithOutputLimit(context.Background(), 64), `{"model":"Qwen/Qwen3.8-27B","encrypted_request":"deadbeef","max_tokens":0}`},
		{"plain body missing max_tokens even with context limit", WithOutputLimit(context.Background(), 64), `{"model":"Qwen/Qwen3.8-27B","messages":[{"role":"user","content":"hi"}]}`},
		{"empty encrypted_request with context limit", WithOutputLimit(context.Background(), 64), `{"model":"Qwen/Qwen3.8-27B","encrypted_request":""}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			limit := newTestDispatchLimit(t)
			if err := limit.reserve(makeDispatchReq(t, tc.ctx, tc.body)); !errors.Is(err, ErrDispatchLimit) {
				t.Errorf("%s: err = %v, want ErrDispatchLimit", tc.name, err)
			}
			chats, micros, err := readUsed(limit.used)
			if err != nil || chats != 0 || micros != 0 {
				t.Errorf("%s: used = (%d, %d, %v), want (0, 0, nil)", tc.name, chats, micros, err)
			}
		})
	}
}
