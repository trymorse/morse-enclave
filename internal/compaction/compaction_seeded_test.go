package compaction

import (
	"math/rand/v2"
	"strings"
	"testing"
)

func TestPromptAndBoundsSeeded(t *testing.T) {
	checkPromptTemplates(t)
	rng := rand.New(rand.NewPCG(0xc0a9, 0x9e3779b97f4a7c15))
	for range 128 {
		checkSeededBounds(t, rng)
	}
}

func checkPromptTemplates(t *testing.T) {
	t.Helper()
	if Prompt() != PromptWithin(0) {
		t.Fatalf("Prompt() != PromptWithin(0)")
	}
	if strings.Contains(Prompt(), "{{words}}") || !strings.Contains(Prompt(), "3,000") {
		t.Fatalf("Prompt() did not substitute 3,000 words")
	}
	if strings.TrimSpace(SummaryPrefix()) == "" {
		t.Fatalf("SummaryPrefix() is empty")
	}
	if !strings.Contains(PromptWithin(500), "100") {
		t.Fatalf("small PromptWithin(500) missing 100-word floor")
	}
	if !strings.Contains(PromptWithin(5000), "1,500") {
		t.Fatalf("mid PromptWithin(5000) missing 1,500")
	}
}

func checkSeededBounds(t *testing.T, rng *rand.Rand) {
	t.Helper()
	maxTok := rng.IntN(32768) - 100
	if strings.Contains(PromptWithin(maxTok), "{{words}}") {
		t.Fatalf("PromptWithin(%d) left {{words}} placeholder", maxTok)
	}
	ctxTok := rng.IntN(200_000) + 4096
	defMax := rng.IntN(32768) + 256
	if ct := CharacterThreshold(ctxTok); ct > ctxTok-PromptOverhead || ct > ctxTok*ThresholdPercent/100 {
		t.Fatalf("CharacterThreshold(%d) = %d exceeded bounds", ctxTok, ct)
	}
	if th := Threshold(ctxTok, defMax); th > ctxTok*ThresholdPercent/100 {
		t.Fatalf("Threshold(%d, %d) = %d exceeded 80%%", ctxTok, defMax, th)
	}
	limit := rng.IntN(200_000) + 1000
	modelTok := rng.IntN(200_000) + 1000
	if rev := ReplyReserve(limit, modelTok); rev < 0 || (rev > 0 && limit-rev < limit/3) {
		t.Fatalf("ReplyReserve(%d, %d) = %d violated 1/3 floor", limit, modelTok, rev)
	}
}
