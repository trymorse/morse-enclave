package near_test

import (
	"bytes"
	"crypto/ed25519"
	crand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"morse/backend/internal/e2ee/near"
)

func TestSeededNearHeadersAndSealCodec(t *testing.T) {
	pubC, _, _ := ed25519.GenerateKey(crand.Reader)
	pubM, privM, _ := ed25519.GenerateKey(crand.Reader)
	hexC, hexM := hex.EncodeToString(pubC), hex.EncodeToString(pubM)
	getOf := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

	badCases := []struct {
		name string
		m    map[string]string
		want error
	}{
		{"algo", map[string]string{near.HeaderSigningAlgo: "rsa", near.HeaderVersion: near.VersionV3}, near.ErrInvalidAlgo},
		{"ver", map[string]string{near.HeaderSigningAlgo: "ed25519", near.HeaderVersion: "2"}, near.ErrInvalidVersion},
		{"partial", map[string]string{near.HeaderSigningAlgo: "ed25519", near.HeaderVersion: near.VersionV3, near.HeaderAllFields: "false"}, near.ErrPartialFields},
		{"missing_keys", map[string]string{near.HeaderSigningAlgo: "ed25519", near.HeaderVersion: near.VersionV3}, near.ErrHeaderMissing},
		{"bad_hex_key", map[string]string{near.HeaderSigningAlgo: "ed25519", near.HeaderVersion: near.VersionV3, near.HeaderClientKey: "zz", near.HeaderModelKey: hexM}, near.ErrInvalidKey},
		{"bad_point_key", map[string]string{near.HeaderSigningAlgo: "ed25519", near.HeaderVersion: near.VersionV3, near.HeaderClientKey: hexC, near.HeaderModelKey: "0200000000000000000000000000000000000000000000000000000000000000"}, near.ErrInvalidKey},
	}
	for _, tc := range badCases {
		if _, sealed, err := near.ParseHeaders(getOf(tc.m)); !sealed || !errors.Is(err, tc.want) {
			t.Fatalf("%s: sealed=%v err=%v, want %v", tc.name, sealed, err, tc.want)
		}
	}

	v2 := near.Params{Client: pubC, Model: pubM, V3: false}
	ct, err := v2.Seal("content", []byte("hello"))
	if err != nil {
		t.Fatalf("v2.Seal: %v", err)
	}
	if got, err := v2.Open(privM, "content", ct); err != nil || string(got) != "hello" {
		t.Fatalf("v2.Open = %q, %v", got, err)
	}
	if _, err := v2.Open(privM, "content", "zz"); err == nil {
		t.Fatal("Open accepted invalid hex")
	}
	if _, err := v2.Open(privM, "content", "abcd"); err == nil {
		t.Fatal("Open accepted short ciphertext")
	}
	if _, err := (near.Params{Client: pubC, Model: ed25519.PublicKey{1, 2, 3}}).Seal("content", []byte("x")); err == nil {
		t.Fatal("Seal accepted invalid model key")
	}
	badHex := `"` + strings.Repeat("a", 143) + `z"`
	if near.IsCiphertext([]byte(badHex)) {
		t.Fatal("IsCiphertext accepted non-hex at minimum ciphertext length")
	}
}

type nearToolCtx struct {
	p     near.Params
	privM ed25519.PrivateKey
	rng   *rand.Rand
}

func checkNearToolsRoundtrip(t *testing.T, tc nearToolCtx, i int) {
	t.Helper()
	name := fmt.Sprintf("fn_%d", tc.rng.IntN(1000))
	desc := fmt.Sprintf("desc %d", tc.rng.IntN(1000))
	toolsJSON := json.RawMessage(fmt.Sprintf(`[{"type":"function","function":{"name":%q,"description":%q,"parameters":{"type":"object"}}}]`, name, desc))
	if !near.Tools(toolsJSON, near.Plain) {
		t.Fatalf("seed %d: Tools rejected valid plain tools", i)
	}
	sealedTools, err := near.SealTools(toolsJSON, tc.p.Seal)
	if err != nil {
		t.Fatalf("seed %d: SealTools: %v", i, err)
	}
	if !near.Tools(sealedTools, func(_ string, raw json.RawMessage) bool { return near.IsCiphertext(raw) }) {
		t.Fatalf("seed %d: Tools rejected sealed tools", i)
	}

	callID := fmt.Sprintf("call_%d", tc.rng.IntN(1000))
	callsJSON := json.RawMessage(fmt.Sprintf(`[{"id":%q,"type":"function","function":{"name":%q,"arguments":"{\"k\":1}"}}]`, callID, name))
	if !near.Calls(callsJSON, near.Plain) {
		t.Fatalf("seed %d: Calls rejected valid plain calls", i)
	}
	sealedCalls, err := near.SealCalls(callsJSON, tc.p.Seal)
	if err != nil {
		t.Fatalf("seed %d: SealCalls: %v", i, err)
	}
	var unpacked []struct {
		Function struct{ Name string } `json:"function"`
	}
	if err := json.Unmarshal(sealedCalls, &unpacked); err != nil {
		t.Fatalf("seed %d: unmarshal sealed calls: %v", i, err)
	}
	if openedName, err := tc.p.Open(tc.privM, near.LabelCallName, unpacked[0].Function.Name); err != nil || string(openedName) != name {
		t.Fatalf("seed %d: opened call name = %q %v, want %q", i, openedName, err, name)
	}
}

func TestSeededNearToolsAndCallsCodec(t *testing.T) {
	pubC, _, _ := ed25519.GenerateKey(crand.Reader)
	pubM, privM, _ := ed25519.GenerateKey(crand.Reader)
	tc := nearToolCtx{p: near.Params{Client: pubC, Model: pubM, V3: true}, privM: privM, rng: rand.New(rand.NewPCG(4272, 12))}
	for i := range 16 {
		checkNearToolsRoundtrip(t, tc, i)
	}
}

func TestSeededNearToolsAndCallsRejections(t *testing.T) {
	if !near.IsToolChoice(json.RawMessage(`"auto"`)) || near.IsToolChoice(json.RawMessage(`"bogus"`)) {
		t.Fatal("IsToolChoice mismatch")
	}
	if !near.IsCallID(json.RawMessage(`"call_1"`)) || near.IsCallID(json.RawMessage(`"bad id!"`)) {
		t.Fatal("IsCallID mismatch")
	}
	if near.Tools(json.RawMessage(`[{"type":"other"}]`), near.Plain) {
		t.Fatal("Tools accepted non-function type")
	}
	for _, raw := range []string{`[{"type":"function","function":{"name":123}}]`, `[{"type":"function","function":{"name":"a","strict":true}}]`, `[{"type":"function","function":{"name":"a"},"cache_control":{}}]`} {
		if near.Tools(json.RawMessage(raw), near.Plain) {
			t.Fatalf("Tools accepted %s, a field NEAR does not label or a name that is no text", raw)
		}
	}
	if near.Calls(json.RawMessage(`[{"id":"bad id!","type":"function","function":{"name":"a","arguments":"{}"}}]`), near.Plain) {
		t.Fatal("Calls accepted invalid call id")
	}
}

func TestSeededNearSealingRefusesToolsAndCallsItCannotSeal(t *testing.T) {
	pubC, _, _ := ed25519.GenerateKey(crand.Reader)
	pubM, _, _ := ed25519.GenerateKey(crand.Reader)
	p := near.Params{Client: pubC, Model: pubM, V3: true}
	failSealer := func(string, []byte) (string, error) { return "", errors.New("boom") }
	for _, raw := range []string{`{}`, `[{"type":"other"}]`, `[{"type":"function","function":{"name":123}}]`} {
		if _, err := near.SealTools(json.RawMessage(raw), p.Seal); err == nil {
			t.Fatalf("SealTools accepted %s", raw)
		}
	}
	if _, err := near.SealTools(json.RawMessage(`[{"type":"function","function":{"name":"a"}}]`), failSealer); err == nil {
		t.Fatal("SealTools swallowed sealer error")
	}
	for _, raw := range []string{`{}`, `[{"id":"ok","type":"other"}]`} {
		if _, err := near.SealCalls(json.RawMessage(raw), failSealer); err == nil {
			t.Fatalf("SealCalls accepted %s", raw)
		}
	}
	if _, err := near.SealCalls(json.RawMessage(`[{"id":"ok","type":"function","function":{"name":"a","arguments":"{}"}}]`), failSealer); err == nil {
		t.Fatal("SealCalls swallowed sealer error")
	}
}

type sealedReply struct {
	client  ed25519.PublicKey
	server  ed25519.PrivateKey
	asked   *near.Exchange
	objects []string
	events  []string
}

func sealReply(t *testing.T, rng *rand.Rand, events int) sealedReply {
	t.Helper()
	client, _, _ := ed25519.GenerateKey(crand.Reader)
	public, server, _ := ed25519.GenerateKey(crand.Reader)
	r := sealedReply{client: client, server: server}
	chat := []byte(fmt.Sprintf(`{"model":"m","stream":true,"messages":[{"role":"user","content":%q}]}`, randomText(rng)))
	sealed, asked, err := near.Asked{Client: client, Model: "m", Stream: true}.SealChat(public, chat, time.Unix(1796050000, 0))
	if err != nil {
		t.Fatal(err)
	}
	r.asked = asked
	opened, _, answering, err := near.Asked{Client: client, Model: "m", Stream: true}.OpenChat(server, sealed)
	if err != nil || !bytes.Equal(opened, chat) {
		t.Fatalf("the server opened %q, %v; want %q", opened, err, chat)
	}
	frame := func(field string, kind near.FrameKind, plain string) {
		sealed, err := answering.SealFrame(kind, []byte(plain))
		if err != nil {
			t.Fatal(err)
		}
		r.objects = append(r.objects, `{"`+field+`":"`+sealed+`"}`)
	}
	for range events {
		event := fmt.Sprintf(`{"choices":[{"delta":{"content":%q}}]}`, randomText(rng))
		r.events = append(r.events, event)
		frame("encrypted_event", near.FrameEvent, event)
	}
	frame("encrypted_end", near.FrameEnd, fmt.Sprintf(`{"chunk_count":%d}`, events))
	return r
}

func randomText(rng *rand.Rand) string {
	const letters = "ab \n\"\\é漢🌍"
	runes := []rune(letters)
	out := make([]rune, rng.IntN(400))
	for i := range out {
		out[i] = runes[rng.IntN(len(runes))]
	}
	return string(out)
}

func (r sealedReply) opens(order []int) ([]string, bool) {
	x := *r.asked
	var got []string
	for _, i := range order {
		plain, err := x.OpenReply([]byte(r.objects[i]))
		if err != nil {
			return nil, false
		}
		if plain != nil {
			got = append(got, string(plain))
		}
	}
	return got, x.Ended() == nil
}

func everyOrder(objects, longest int, visit func(order []int)) {
	var walk func(order []int)
	walk = func(order []int) {
		visit(order)
		if len(order) == longest {
			return
		}
		for i := range objects {
			walk(append(slices.Clone(order), i))
		}
	}
	walk(nil)
}

// why: The ask is a reply only the checked server wrote. A gateway between it and the client could drop, repeat or move
func TestSeededAVersion4ReplyOpensOnlyWholeAndInTheOrderItWasSealed(t *testing.T) {
	rng := rand.New(rand.NewPCG(8983, 4))
	for events := range 5 {
		r := sealReply(t, rng, events)
		whole := []int{0, 1, 2, 3, 4}[:len(r.objects)]
		if got, ok := r.opens(whole); !ok || !slices.Equal(got, r.events) {
			t.Fatalf("%d events opened as %q whole %t, want %q", events, got, ok, r.events)
		}
		everyOrder(len(r.objects), len(r.objects)+1, func(order []int) {
			if _, ok := r.opens(order); ok && !slices.Equal(order, whole) {
				t.Errorf("%d events: the order %v opened as a whole reply", events, order)
			}
		})
	}
}
