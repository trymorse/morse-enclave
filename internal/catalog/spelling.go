package catalog

import (
	"fmt"
	"strings"

	"morse/backend/internal/enum"
)

type Spelling uint8

const (
	TierSpelling Spelling = iota
	ZDRSpelling
)

var spelled = [...]enum.Names[Tier]{
	TierSpelling: tierNames,
	ZDRSpelling:  {Anon: "anon", Private: "zdr", TEE: "tee", E2EE: "e2ee"},
}

// why: morseinference.com renamed its Private tier ZDR, so every API name the door serves under that domain, dev's
// included, takes and answers only zdr for it, while trymorse.ai's names keep private. An empty host, a caller the door
// named no host for, is trymorse.ai's.
func SpellingAt(doorHost string) Spelling {
	if strings.HasSuffix(doorHost, ".morseinference.com") {
		return ZDRSpelling
	}
	return TierSpelling
}

func (s Spelling) names() enum.Names[Tier] {
	if int(s) < len(spelled) {
		return spelled[s]
	}
	return tierNames
}

func (s Spelling) Name(t Tier) string { return s.names().String(t) }

func (s Spelling) Parse(name string) (Tier, error) {
	t, ok := s.names().Parse(name)
	if !ok {
		return 0, fmt.Errorf("tier %q must be one of %s", name, s.List())
	}
	return t, nil
}

func (s Spelling) List() string { return s.names().List() }
