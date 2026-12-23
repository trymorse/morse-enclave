package tokenizer

import (
	"context"
	"fmt"
)

type Any struct{}

// why: these two disagree with each other most, so between them they were the densest or within a fifth of it on every
// kind of text tried, and counting with all four would leave a long prompt no time to finish.
var anyOf = [...]string{"glm-5", "kimi-k3"}

func (Any) Count(ctx context.Context, text string) (int, error) {
	most := 0
	for _, name := range anyOf {
		t, err := Load(name)
		if err != nil {
			return 0, err
		}
		n, err := t.Count(ctx, text)
		if err != nil {
			return 0, fmt.Errorf("tokenizer %q: %w", name, err)
		}
		most = max(most, n)
	}
	// why: some models' tokenizers never join two digits or two line breaks.
	alone := 0
	for i := range len(text) {
		if c := text[i]; '0' <= c && c <= '9' || c == '\n' || c == '\r' {
			alone++
		}
	}
	return most + (most+3)/4 + alone, nil
}
