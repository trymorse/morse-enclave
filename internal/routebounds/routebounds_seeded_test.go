package routebounds

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

func TestReadAndBreachesSeeded(t *testing.T) {
	baseJSON := []byte(`{"models":[{"id":"m/a","endpoints":[{"id":"e1","provider":"p1","api_key_env":"K1","base_url":"https://h1.example","tier":"private","retention":"vendor"},{"id":"e2","provider":"p2","api_key_env":"K2","base_url":"https://h2.example","tier":"tee","retention":"zdr"}]}]}`)
	boot, err := Read(baseJSON)
	if err != nil {
		t.Fatalf("Read base: %v", err)
	}
	if breaches := boot.Breaches(boot); len(breaches) != 0 {
		t.Fatalf("self breaches = %v", breaches)
	}

	for _, bad := range [][]byte{
		[]byte(`{}` + ` trailing`),
		[]byte(`{"models":"not-a-slice"}`),
		[]byte(`not-json`),
	} {
		if _, err := Read(bad); err == nil {
			t.Fatalf("Read(%q) succeeded, want error", bad)
		}
	}

	rng := rand.New(rand.NewPCG(0x7007, 0x9e3779b97f4a7c15))
	for range 32 {
		checkSeededBreachKinds(t, boot, rng)
	}
	unnamed := Breach{Rule: Rule(99), Names: []string{"x"}}.String()
	if !strings.Contains(unnamed, "99") {
		t.Fatalf("unnamed breach String() = %q", unnamed)
	}
}

func checkSeededBreachKinds(t *testing.T, boot Table, rng *rand.Rand) {
	t.Helper()
	tag := fmt.Sprintf("x%x", rng.Uint32())
	offeredJSON := fmt.Sprintf(`{"models":[{"id":"m/a","endpoints":[
		{"id":"e1","provider":"p1","api_key_env":"K2","base_url":"https://h1.example","tier":"private","retention":"zdr"},
		{"id":"e2","provider":"p2","api_key_env":"K2","base_url":"https://h2.example","tier":"tee","retention":"zdr","extra":%q},
		{"id":"e3","provider":"p-%s","api_key_env":"K1","base_url":"https://h1.example","tier":"private","retention":"vendor"}
	]}]}`, tag, tag)
	offered, err := Read([]byte(offeredJSON))
	if err != nil {
		t.Fatalf("Read offered: %v", err)
	}
	breaches := boot.Breaches(offered)
	seen := map[Rule]bool{}
	for _, b := range breaches {
		seen[b.Rule] = true
		if b.String() == "" {
			t.Fatalf("empty Breach.String() for %+v", b)
		}
	}
	for _, want := range []Rule{NewValue, NewPairing, AttestedChanged, ClaimRaised} {
		if !seen[want] {
			t.Fatalf("missing breach rule %d in %v", want, breaches)
		}
	}
}
