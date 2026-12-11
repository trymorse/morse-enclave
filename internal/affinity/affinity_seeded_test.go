package affinity

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
)

func TestAffinitySeeded(t *testing.T) {
	rng := rand.New(rand.NewPCG(0xaff1, 0x9e3779b97f4a7c15))
	k := checkSeededKeysAndRedaction(t, rng)
	checkSeededConversations(t, rng, k)
	checkSeededDigestCodec(t, rng)
	checkSeededOpeningDigest(t, rng)
}

func checkSeededKeysAndRedaction(t *testing.T, rng *rand.Rand) Key {
	t.Helper()
	if _, err := ParseKey("short"); err == nil {
		t.Fatalf("short key accepted")
	}
	k, err := ParseKey(strings.Repeat("a", 32))
	if err != nil || !k.Set() {
		t.Fatalf("ParseKey(32): %v", err)
	}
	if k.String() != "affinity.Key(redacted)" || k.GoString() != "affinity.Key(redacted)" {
		t.Fatalf("Key redaction mismatch: %q %q", k.String(), k.GoString())
	}
	var wkSecret [32]byte
	for i := range wkSecret {
		wkSecret[i] = byte(rng.IntN(256))
	}
	wk := NewWorkerKey(wkSecret)
	if wk.String() != "affinity.WorkerKey(redacted)" || wk.GoString() != "affinity.WorkerKey(redacted)" {
		t.Fatalf("WorkerKey redaction mismatch")
	}
	return k
}

func checkSeededConversations(t *testing.T, rng *rand.Rand, k Key) {
	t.Helper()
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	for range 64 {
		checkOneConversation(t, rng, k, now)
	}
}

func checkOneConversation(t *testing.T, rng *rand.Rand, k Key, now time.Time) {
	t.Helper()
	var acct [16]byte
	for i := range acct {
		acct[i] = byte(rng.IntN(256))
	}
	scope := Scope{Owner: AccountOwner(acct), Model: "m/a", Tier: catalog.Private}
	cZero := k.Conversation(scope, Digest{})
	if cZero.String() != "affinity.Conversation(redacted)" || cZero.GoString() != "affinity.Conversation(redacted)" {
		t.Fatalf("Conversation redaction mismatch")
	}
	if cZero.Trial(0) || !cZero.Trial(WholeShare) {
		t.Fatalf("Trial boundary failed")
	}
	if got := k.CacheKey(now, "v1", scope, Digest{}); got != "" {
		t.Fatalf("zero digest CacheKey = %q, want empty", got)
	}
	var sumBytes [32]byte
	for i := range sumBytes {
		sumBytes[i] = byte(rng.IntN(256))
	}
	d := DigestOfSum(sumBytes)
	if d.String() != "affinity.Digest(redacted)" || d.GoString() != "affinity.Digest(redacted)" {
		t.Fatalf("Digest redaction mismatch")
	}
	if k.Conversation(scope, d) == cZero {
		t.Fatalf("zero and non-zero digest collided")
	}
	if ck := k.CacheKey(now, "v1", scope, d); len(ck) != 32 {
		t.Fatalf("CacheKey len = %d, want 32", len(ck))
	}
}

func checkSeededDigestCodec(t *testing.T, rng *rand.Rand) {
	t.Helper()
	var d Digest
	if err := d.UnmarshalText([]byte("abcd")); err == nil {
		t.Fatalf("short digest accepted")
	}
	if err := d.UnmarshalText([]byte(strings.Repeat("z", 64))); err == nil {
		t.Fatalf("non-hex digest accepted")
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("seed-%d", rng.Uint64())))
	if err := d.UnmarshalText([]byte(hex.EncodeToString(sum[:]))); err != nil || d.Sum() != sum {
		t.Fatalf("valid digest UnmarshalText failed: %v", err)
	}
}

func checkSeededOpeningDigest(t *testing.T, rng *rand.Rand) {
	t.Helper()
	for range 32 {
		key := fmt.Sprintf("pk-%x", rng.Uint32())
		reqKey := mustParseChatReq(t, fmt.Sprintf(`{"model":"m/a","prompt_cache_key":%q,"messages":[{"role":"user","content":"hi"}]}`, key))
		if d, fromOpen := DigestOf(reqKey); d.IsZero() || fromOpen {
			t.Fatalf("prompt_cache_key DigestOf = (%v, %v)", d.IsZero(), fromOpen)
		}
		reqEmptyKey := mustParseChatReq(t, `{"model":"m/a","prompt_cache_key":"","messages":[{"role":"user","content":"hi"}]}`)
		if d, _ := DigestOf(reqEmptyKey); !d.IsZero() || !OptedOut(reqEmptyKey) {
			t.Fatalf("empty prompt_cache_key should opt out")
		}
		reqBadField := mustParseChatReq(t, `{"model":"m/a","prompt_cache_key":123,"session_id":"sess-1","messages":[{"role":"user","content":"hi"}]}`)
		if d, fromOpen := DigestOf(reqBadField); d.IsZero() || fromOpen {
			t.Fatalf("session_id fallback DigestOf = (%v, %v)", d.IsZero(), fromOpen)
		}
		reqEmptyOpen := mustParseChatReq(t, `{"model":"m/a","messages":[{"role":"user","content":""}]}`)
		if d, _ := DigestOf(reqEmptyOpen); !d.IsZero() {
			t.Fatalf("empty opening produced non-zero digest")
		}
	}
}

func mustParseChatReq(t *testing.T, raw string) *chat.Request {
	t.Helper()
	req, err := chat.ParseRequest(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return req
}
