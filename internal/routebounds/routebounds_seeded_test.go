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

func TestSeededAKeyTheLoaderFoldsOntoAnotherRefusesTheFile(t *testing.T) {
	t.Log("intent: Breaches never misses a key the routes loader reads, whatever its spelling (audit row B0327)")
	const clean = `{"models":[{"id":"m/a","endpoints":[{"id":"e1","provider":"p1","api_key_env":"K1","base_url":"https://h1.example","tier":"private","retention":"vendor"}]}]}`
	if _, err := Read([]byte(clean)); err != nil {
		t.Fatalf("the file with every key spelled as written: %v", err)
	}
	for key, aliases := range map[string][]string{
		"base_url": {"ba\u017fe_url", `ba\u017fe_url`, "BASE_URL", "Base_url"}, "api_key_env": {"api_\u212aey_env", "Api_Key_Env"},
		"provider": {"Provider"}, "retention": {"Retention"}, "tier": {"TIER"}, "endpoints": {"endpoint\u017f"}, "models": {"model\u017f"}, "id": {"ID"},
	} {
		written := []string{`"` + key + `":null,"` + key + `":`}
		for _, alias := range aliases {
			written = append(written, `"`+alias+`":null,"`+key+`":`, `"`+key+`":null,"`+alias+`":`, `"`+alias+`":`)
		}
		for _, keys := range written {
			if _, err := Read([]byte(strings.Replace(clean, `"`+key+`":`, keys, 1))); err == nil {
				t.Errorf("%s in place of %q: the file was read, want it refused", keys, key)
			}
		}
	}
}
