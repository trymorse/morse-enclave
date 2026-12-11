package privacyveil

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func seededSpansOf(text string, typed map[string]Type) []Span {
	var spans []Span
	for _, val := range slices.Sorted(maps.Keys(typed)) {
		if i := strings.Index(text, val); i >= 0 {
			spans = append(spans, Span{Start: i, End: i + len(val), Type: typed[val]})
		}
	}
	return spans
}

func seededVeilOf(texts []string, typed map[string]Type) *Veil {
	segments := make([]Segment, len(texts))
	all := make([][]Span, len(texts))
	for i, text := range texts {
		segments[i] = Segment{Text: text, Literal: true}
		all[i] = seededSpansOf(text, typed)
	}
	return New(segments, all)
}

type stubFilter struct {
	fn func(context.Context, string) (Redaction, error)
}

func (s stubFilter) Redact(ctx context.Context, text string) (Redaction, error) {
	return s.fn(ctx, text)
}

func TestSeededPrivacyVeilTypesValidationAndSpans(t *testing.T) {
	var typ Type
	if err := typ.UnmarshalText([]byte("SSN")); err != nil || typ != SSN {
		t.Fatalf("UnmarshalText(SSN) = %v, %v", typ, err)
	}
	if b, err := SSN.MarshalText(); err != nil || string(b) != "SSN" {
		t.Fatalf("MarshalText(SSN) = %q, %v", b, err)
	}
	if got, ok := TypeOfLabel("UNKNOWN_LABEL"); ok || got != PII {
		t.Fatalf("TypeOfLabel(UNKNOWN) = %v, %v", got, ok)
	}
	text := "My ssn is 512447810, dashed 512-44-7810, card 4111-1111-1111-1111, bad 000-00-0000."
	if found := Validated(text); len(found) < 3 {
		t.Fatalf("Validated found %+v, want SSNs and Card", found)
	}
	merged := merge([]Span{{Start: 0, End: 5, Type: Name}, {Start: 0, End: 8, Type: Email}}, []Span{{Start: 0, End: 4, Type: SSN}})
	if len(merged) != 1 || merged[0].Type != SSN {
		t.Fatalf("merge = %+v, want SSN winner", merged)
	}
	if _, _, ok := ByteOffsets("hi", 5, 6); ok {
		t.Fatal("ByteOffsets accepted out-of-range runes")
	}
	for _, r := range [][2]int{{-1, 1}, {2, 1}} {
		if _, _, ok := ByteOffsets("hi", r[0], r[1]); ok {
			t.Fatalf("ByteOffsets accepted runes %d to %d", r[0], r[1])
		}
	}
	if s, e, ok := ByteOffsets("hi", 2, 2); !ok || s != 2 || e != 2 {
		t.Fatalf("ByteOffsets(end) = %d,%d,%v", s, e, ok)
	}
	_ = merge([]Span{{Start: 0, End: 4, Type: Email}, {Start: 0, End: 4, Type: Card}}, nil)
	_ = merge([]Span{{Start: 0, End: 4, Type: Address}, {Start: 0, End: 4, Type: Phone}}, nil)
	_ = Validated("random 512447810 and 4111-1111-1111-1112 and 4111 1111-1111-1111")
}

func TestSeededPrivacyVeilSubstitutionAndReport(t *testing.T) {
	v := seededVeilOf(
		[]string{"[NAME_1] Jane Doe met John Doe and Jane. Ivy Stone."},
		map[string]Type{"Jane Doe": Name, "John Doe": Name, "Jane": Name, "Ivy Stone": Name},
	)
	sub := v.Substitute("Jane Doe met John Doe and Jane. [NAME_1]")
	if !strings.Contains(sub, "[NAME_2]") || v.String() == "" || v.GoString() != v.String() {
		t.Fatalf("Substitute = %q, String = %q", sub, v.String())
	}
	if !v.Holds("Jane Doe is here") || v.Holds("[NAME_2] is veiled") {
		t.Fatal("Holds check failed")
	}
	if err := v.Egress([]byte("not json Jane Doe")); !errors.Is(err, ErrLeak) {
		t.Fatalf("Egress leak err = %v, want ErrLeak", err)
	}
	var ents []Entity
	for i := range 2000 {
		ents = append(ents, Entity{Placeholder: fmt.Sprintf("[NAME_%d]", i+1), Value: strings.Repeat("A", 80), Type: Name})
	}
	if raw := (Report{Entities: ents}).JSON(); len(raw) == 0 {
		t.Fatal("Report.JSON returned empty")
	}
	vPhone := seededVeilOf([]string{"+1 (415) 555-0199 Mark"}, map[string]Type{"(415) 555-0199": Phone, "Mark": Name})
	_ = vPhone.Substitute("Remarkable +1 415-555-0199x +415-555-0199")
	if got := vPhone.Substitute("Marksman called (415) 555-0199"); !strings.HasPrefix(got, "Marksman") || strings.Contains(got, "(415)") {
		t.Fatalf("Substitute = %q, want a name inside a word kept and the parenthesised number veiled whole", got)
	}
	vPlus := seededVeilOf([]string{"reach +1 415 555 0199"}, map[string]Type{"+1 415 555 0199": Phone})
	if got := vPlus.Substitute("call +1 415 555 0199 today"); strings.Contains(got, "+") {
		t.Fatalf("Substitute = %q, want the + of a number written with it veiled too", got)
	}
	_ = New([]Segment{{Text: "hi", Literal: true}}, [][]Span{{{Start: -1, End: 1, Type: Name}}})
}

func TestSeededPrivacyVeilPlanSpreadsLongSegmentsOverItsWindows(t *testing.T) {
	rng := rand.New(rand.NewPCG(4272, 25))
	var segs []Segment
	for range 3 {
		var b strings.Builder
		for b.Len() < MaxPiece/2 {
			fmt.Fprintf(&b, "word%d café ", rng.IntN(1000))
		}
		segs = append(segs, Segment{Text: b.String(), Literal: true})
	}
	if pieces := Plan(segs, func(int) bool { return false }); len(pieces) > 0 {
		t.Fatalf("all-false needs produced %d pieces", len(pieces))
	}
	whole := Plan(segs, func(int) bool { return true })
	if spread := Spread(segs, func(int) bool { return true }, whole); len(spread) == 0 || len(spread) > Windows {
		t.Fatalf("Spread = %d pieces, want 1..%d", len(spread), Windows)
	}
	mid := []Segment{{Text: strings.Repeat("word ", 4<<10), Literal: true}}
	if spread := Spread(mid, func(int) bool { return true }, Plan(mid, func(int) bool { return true })); len(spread) < 2 || len(spread) > Windows {
		t.Fatalf("Spread of %d bytes = %d pieces, want 2..%d", Bytes(Plan(mid, func(int) bool { return true })), len(spread), Windows)
	}
	smallSeg := []Segment{{Text: strings.Repeat("word ", 60), Literal: true}}
	_ = Spread(smallSeg, func(int) bool { return true }, Plan(smallSeg, func(int) bool { return true }))
}

func TestSeededPrivacyVeilScanRefusals(t *testing.T) {
	s1 := []Segment{{Text: "hello", Literal: true}}
	p1 := Plan(s1, func(int) bool { return true })
	if _, err := Scan(context.Background(), stubFilter{fn: func(context.Context, string) (Redaction, error) {
		return Redaction{}, errors.New("down")
	}}, nil, 1, s1, nil, p1); err == nil {
		t.Fatal("Scan swallowed filter error")
	}
	if _, err := Scan(context.Background(), stubFilter{fn: func(context.Context, string) (Redaction, error) {
		return Redaction{Spans: []LabeledSpan{{Label: "BOGUS", Start: 0, End: 5}, {Label: "PERSON", Start: 10, End: 20}}}, nil
	}}, nil, 1, s1, nil, p1); !errors.Is(err, ErrSpan) {
		t.Fatalf("Scan out-of-range span err = %v, want ErrSpan", err)
	}
	cancelled, cancelScan := context.WithCancel(context.Background())
	cancelScan()
	if _, err := Scan(cancelled, stubFilter{fn: func(context.Context, string) (Redaction, error) { return Redaction{}, nil }}, NewLanes(1), 1, s1, nil, p1); !errors.Is(err, context.Canceled) {
		t.Fatalf("Scan after its caller left err = %v, want canceled", err)
	}
}

func TestSeededPrivacyVeilAskRefusesWhatItCannotRead(t *testing.T) {
	for _, raw := range []string{`{"restore":"bogus"}`, `not-json`, `{"release":"bad"}`, `{"release":[{"tool":"","types":[]}]}`, `{"release":[{"tool":"t","types":["NOPE"]}]}`} {
		if _, err := ParseAsk(json.RawMessage(raw)); !errors.Is(err, ErrAsk) {
			t.Fatalf("ParseAsk(%s) err = %v, want ErrAsk", raw, err)
		}
	}
	ask, err := ParseAsk(json.RawMessage(`{"release":[{"tool":"web","types":["NAME"]},{"tool":"other","types":["EMAIL"]}]}`))
	if err != nil || !ask.Releases("web")(Name) || ask.Releases("web")(Email) {
		t.Fatalf("ParseAsk valid = %+v, %v", ask, err)
	}
}

func TestSeededPrivacyVeilCacheExpiresAndEvictsItsOldest(t *testing.T) {
	now := time.Unix(1000, 0)
	cache := NewCache(256, time.Second, func() time.Time { return now })
	cache.Put(RelayPartition, []byte("u"), "a", []Span{{Start: 0, End: 1, Type: Name}})
	if got, ok := cache.Get(RelayPartition, []byte("u"), "a"); !ok || len(got) != 1 {
		t.Fatalf("Cache missed freshly stored entry: %+v, %v", got, ok)
	}
	cache.Put(RelayPartition, []byte("u"), strings.Repeat("b", 40), []Span{{Start: 0, End: 40, Type: Name}})
	now = now.Add(2 * time.Second)
	if _, ok := cache.Get(RelayPartition, []byte("u"), "a"); ok {
		t.Fatal("Cache returned expired entry")
	}
	small := NewCache(2*(cacheEntryOverhead+24), time.Hour, func() time.Time { return now })
	for _, text := range []string{"first", "second", "third"} {
		small.Put(RelayPartition, []byte("u"), text, []Span{{Start: 0, End: 1, Type: Name}})
	}
	if _, ok := small.Get(RelayPartition, []byte("u"), "first"); ok {
		t.Fatal("a full cache kept its oldest entry")
	}
	if _, ok := small.Get(RelayPartition, []byte("u"), "third"); !ok {
		t.Fatal("a full cache lost its newest entry")
	}
}

func TestSeededPrivacyVeilLanesLetACallerGo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		full := NewLanes(1)
		if err := full.take(context.Background()); err != nil {
			t.Fatal(err)
		}
		waited, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		if err := full.take(waited); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("a take that waited out its caller err = %v, want deadline exceeded", err)
		}
	})
	lanes := NewLanes(1)
	_ = lanes.take(context.Background())
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := lanes.take(cctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Lanes.take err = %v", err)
	}
	lanes.give()
}

func TestSeededPrivacyVeilWildcardReleaseNeverRevealsCardOrSecret(t *testing.T) {
	ask, err := ParseAsk([]byte(`{"release":[{"tool":"*","types":["*"]}]}`))
	if err != nil {
		t.Fatalf("ParseAsk wildcard: %v", err)
	}
	rel := ask.Releases("web_search")
	if !rel(Name) || !rel(Email) {
		t.Fatal("wildcard release should allow Name and Email")
	}
	if rel(Card) || rel(Secret) {
		t.Fatal("wildcard release must never allow Card or Secret")
	}
}
