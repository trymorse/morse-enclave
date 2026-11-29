package catalog

import "testing"

func TestMorseinferenceAPINamesSpellThePrivateTierZDRAndTakeNoOtherName(t *testing.T) {
	for host, want := range map[string]Spelling{
		"api.morseinference.com":     ZDRSpelling,
		"api-dev.morseinference.com": ZDRSpelling,
		"inference.trymorse.ai":      TierSpelling,
		"":                           TierSpelling,
		"morseinference.com.evil":    TierSpelling,
	} {
		if got := SpellingAt(host); got != want {
			t.Errorf("SpellingAt(%q) = %d, want %d", host, got, want)
		}
	}
	for _, c := range []struct {
		s    Spelling
		name string
		tier Tier
		ok   bool
	}{
		{ZDRSpelling, "zdr", Private, true},
		{ZDRSpelling, "private", 0, false},
		{ZDRSpelling, "tee", TEE, true},
		{TierSpelling, "private", Private, true},
		{TierSpelling, "zdr", 0, false},
	} {
		got, err := c.s.Parse(c.name)
		if got != c.tier || (err == nil) != c.ok {
			t.Errorf("spelling %d parses %q as %v, %v; want %v, ok %v", c.s, c.name, got, err, c.tier, c.ok)
		}
	}
	if got := ZDRSpelling.List(); got != "anon, zdr, tee, e2ee" {
		t.Errorf("ZDRSpelling.List() = %q", got)
	}
	if got := ZDRSpelling.Name(Private); got != "zdr" {
		t.Errorf("ZDRSpelling.Name(Private) = %q", got)
	}
	if got := (FloorError{Tier: Private, Floor: TEE, Spelling: ZDRSpelling}).Body().Message; got != "This model is tier zdr, below the request's provider.min_privacy of tee. Choose a model of tier tee or above from GET /v1/models, or lower min_privacy." {
		t.Errorf("a floor error at a zdr name reads %q", got)
	}
}
