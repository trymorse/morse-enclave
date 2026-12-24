package catalog

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

func TestCatalogCodecsSeeded(t *testing.T) {
	rng := rand.New(rand.NewPCG(0xca7a, 0x9e3779b97f4a7c15))
	for range 64 {
		checkSeededKind(t, rng)
		checkSeededInputs(t, rng)
		checkSeededQuantization(t, rng)
		checkSeededResponseFormats(t, rng)
	}
	for _, m := range []Modality{ModalityText, ModalityImage} {
		if m.String() == "" {
			t.Fatalf("Modality(%d).String() empty", m)
		}
	}
	for _, v := range []ReasoningView{ReasoningShown, ReasoningHidden, ReasoningSummarized} {
		if v.String() == "" {
			t.Fatalf("ReasoningView(%d).String() empty", v)
		}
	}
}

func checkSeededKind(t *testing.T, rng *rand.Rand) {
	t.Helper()
	kinds := Kinds()
	k := kinds[rng.IntN(len(kinds))]
	raw, err := k.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText(%v): %v", k, err)
	}
	var got Kind
	if err := got.UnmarshalText(raw); err != nil || got != k {
		t.Fatalf("UnmarshalText(%q) = (%v, %v), want %v", raw, got, err, k)
	}
	bad := fmt.Sprintf("unknown-%x", rng.Uint32())
	if err := got.UnmarshalText([]byte(bad)); err == nil {
		t.Fatalf("UnmarshalText(%q) succeeded, want error", bad)
	}
}

func checkSeededInputs(t *testing.T, rng *rand.Rand) {
	t.Helper()
	switch rng.IntN(5) {
	case 0:
		in, err := ParseInputs(nil)
		if err != nil || !in.TextOnly() || in.String() != "text" {
			t.Fatalf("ParseInputs(nil) = (%v, %v)", in, err)
		}
	case 1:
		in, err := ParseInputs([]string{"text", "image"})
		if err != nil || in.TextOnly() || !in.Reads(ModalityImage) || in.Reads(ModalityVideo) || in.String() != "text, image" {
			t.Fatalf("ParseInputs(text,image) = (%v, %v)", in, err)
		}
		inV, err := ParseInputs([]string{"text", "image", "video"})
		if err != nil || inV.TextOnly() || !inV.Reads(ModalityImage) || !inV.Reads(ModalityVideo) || inV.String() != "text, image, video" {
			t.Fatalf("ParseInputs(text,image,video) = (%v, %v)", inV, err)
		}
	case 2:
		if _, err := ParseInputs([]string{"image"}); err == nil {
			t.Fatalf("ParseInputs([image]) succeeded without text")
		}
	case 3:
		if _, err := ParseInputs([]string{"text", "text"}); err == nil {
			t.Fatalf("ParseInputs([text, text]) succeeded with duplicate")
		}
	default:
		bad := fmt.Sprintf("mod-%x", rng.Uint32())
		if _, err := ParseInputs([]string{"text", bad}); err == nil {
			t.Fatalf("ParseInputs([text, %q]) succeeded", bad)
		}
	}
}

func checkSeededQuantization(t *testing.T, rng *rand.Rand) {
	t.Helper()
	vals := quantizationNames.Values()
	q := vals[rng.IntN(len(vals))]
	got, err := ParseQuantization(q.String())
	if err != nil || got != q {
		t.Fatalf("ParseQuantization(%q) = (%v, %v)", q.String(), got, err)
	}
	bad := fmt.Sprintf("q-%x", rng.Uint32())
	if _, err := ParseQuantization(bad); err == nil {
		t.Fatalf("ParseQuantization(%q) succeeded", bad)
	}
}

func checkSeededResponseFormats(t *testing.T, rng *rand.Rand) {
	t.Helper()
	switch rng.IntN(4) {
	case 0:
		fs, err := ParseResponseFormats([]string{"json_object", "json_schema"})
		if err != nil || !fs.Honours(ResponseFormatJSONObject) || !fs.Honours(ResponseFormatJSONSchema) {
			t.Fatalf("ParseResponseFormats valid = (%v, %v)", fs, err)
		}
	case 1:
		if _, err := ParseResponseFormats([]string{"json_schema", "json_object"}); err == nil {
			t.Fatalf("out-of-order ParseResponseFormats succeeded")
		}
	case 2:
		if _, err := ParseResponseFormats([]string{"json_object", "json_object"}); err == nil {
			t.Fatalf("duplicate ParseResponseFormats succeeded")
		}
	default:
		bad := fmt.Sprintf("fmt-%x", rng.Uint32())
		if _, err := ParseResponseFormats([]string{bad}); err == nil || !strings.Contains(err.Error(), bad) {
			t.Fatalf("unknown ParseResponseFormats(%q) = %v", bad, err)
		}
	}
}
