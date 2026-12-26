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

func wantCardCovered(t *testing.T, before, card, after string) {
	t.Helper()
	text, start := before+card+after, len(before)
	if found := Validated(text); !slices.ContainsFunc(found, func(s Span) bool {
		return s.Type == Card && s.Start <= start && s.End >= start+len(card) && s.End-s.Start <= 76
	}) {
		t.Errorf("Validated(%q) = %+v, want the card %q covered by one span of at most four cards' digits", text, found, card)
	}
}

func TestSeededPrivacyVeilFindsACardWhateverDigitsStandBesideIt(t *testing.T) {
	t.Log("intent: a payment card number is found whatever digits stand beside it, in every pairing below (audit row B0315)")
	cards := [][]string{
		{"4111", "1111", "1111", "1111"},
		{"4111111111111111"},
		{"5555", "5555", "5555", "4444"},
		{"3782", "822463", "10005"},
		{"3056", "930902", "5904"},
		{"4222", "2222", "2222", "2"},
	}
	before := []string{"", "12 ", "1-", "qty 12 ", "2024 ", "4000 ", "4111 ", "12/27 ", "3 4 5 ", "1234567890123456789 ", "555-0100 "}
	after := []string{"", " 12/27", " 123", "-123", " 12 27 123", " 1111", " 4000 1234", "-1234567890123456789", " 1 2 3 4 5 6 7 8 9"}
	tried := 0
	for _, groups := range cards {
		for _, sep := range []string{" ", "-"} {
			card := strings.Join(groups, sep)
			for _, b := range before {
				for _, a := range after {
					wantCardCovered(t, "pay "+b, card, a+" today")
					tried++
				}
			}
		}
	}
	t.Logf("%d texts tried", tried)
	for _, text := range []string{
		"order 4111-1111-1111-1112 12/27",
		"scores 12 4 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1",
		"id 41111111111111111111",
		"years 2019 2020 2021 2022 2023 2024",
	} {
		if found := Validated(text); len(found) != 0 {
			t.Errorf("Validated(%q) = %+v, want nothing found", text, found)
		}
	}
}

func TestSeededPrivacyVeilTakesNoMoreThanTheCardFromTheDigitsBesideIt(t *testing.T) {
	t.Log("intent: a card found beside other numbers leaves those numbers readable (audit row B0315)")
	for text, want := range map[string][]string{
		"pay 4111 1111 1111 1111 12/27 today":        {"4111 1111 1111 1111"},
		"pay 4111 1111 1111 1111 123 today":          {"4111 1111 1111 1111"},
		"qty 12 5555-5555-5555-4444 today":           {"5555-5555-5555-4444"},
		"4111111111111111 and 3782-822463-10005":     {"4111111111111111", "3782-822463-10005"},
		"4111 1111 1111 1111, then 4222 2222 2222 2": {"4111 1111 1111 1111", "4222 2222 2222 2"},
	} {
		var got []string
		for _, s := range Validated(text) {
			got = append(got, text[s.Start:s.End])
		}
		if !slices.Equal(got, want) {
			t.Errorf("Validated(%q) found %q, want %q", text, got, want)
		}
	}
}

func validatedVeil(texts ...string) *Veil {
	segments := make([]Segment, len(texts))
	spans := make([][]Span, len(texts))
	for i, text := range texts {
		segments[i] = Segment{Text: text, Literal: true}
		spans[i] = Validated(text)
	}
	return New(segments, spans)
}

func TestSeededPrivacyVeilHidesACardJoinedToItsCodeWhereverElseItIsWritten(t *testing.T) {
	t.Log("intent: a payment card number is hidden however the chat writes it again (audit row B0315)")
	// why: 4242 4242 4242 4242 and the same digits followed by 105 both pass the card check, so the two join.
	v := validatedVeil("pay 4242 4242 4242 4242 105 today")
	for _, again := range []string{"4242.4242.4242.4242", "4242424242424242", "4242-4242-4242-4242"} {
		if got := v.Substitute("card " + again + " again"); got != "card [CARD_1] again" {
			t.Errorf("Substitute(%q) = %q, want it hidden", again, got)
		}
		if !v.Holds("card " + again + " again") {
			t.Errorf("Holds(%q) = false, want the last check to find it", again)
		}
	}
}

func TestSeededPrivacyVeilBoundsTheSpanAChainOfCardsMakes(t *testing.T) {
	t.Log("intent: one chat of repeated digits cannot hold a server core, and no digit of a card in it is sent (audit row B0315)")
	text := strings.Repeat("4242 ", 50<<10)
	end := 0
	for _, s := range Validated(text) {
		if s.End-s.Start > 76 {
			t.Fatalf("a span of %d bytes, want at most 76", s.End-s.Start)
		}
		if strings.Trim(text[end:s.Start], " ") != "" {
			t.Fatalf("%q before byte %d is left uncovered", text[end:s.Start], s.Start)
		}
		end = s.End
	}
	if strings.TrimSpace(text[end:]) != "" {
		t.Fatalf("%q at the end is left uncovered", text[end:])
	}
}

func TestSeededPrivacyVeilSendsNoGroupOfAnyCardInAChain(t *testing.T) {
	t.Log("intent: every card in a run of cards and small numbers is hidden, in 300 seeded runs (audit row B0315)")
	cards := [][]string{{"4111", "1111", "1111", "1111"}, {"5555", "5555", "5555", "4444"}, {"4242", "4242", "4242", "4242"}, {"3782", "822463", "10005"}}
	for seed := range uint64(300) {
		r := rand.New(rand.NewPCG(seed, 315))
		var chain, hidden []string
		for range 2 + r.IntN(12) {
			card := cards[r.IntN(len(cards))]
			chain, hidden = append(chain, card...), append(hidden, card...)
			for range r.IntN(3) {
				chain = append(chain, []string{"12", "2027", "901"}[r.IntN(3)])
			}
		}
		text := strings.Join(chain, " ")
		sent := validatedVeil(text).Substitute(text)
		for _, group := range hidden {
			if strings.Contains(sent, group) {
				t.Fatalf("seed %d: %q is sent as %q, which still shows %s of a card", seed, text, sent, group)
			}
		}
	}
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

// why: #3119 and #3120 refused chats with self_check when a detail was also a setting the sender forwards as written.
func settingsVeil() *Veil {
	return seededVeilOf([]string{"Jane Doe was born in 2000"}, map[string]Type{"Jane Doe": Name, "2000": Date})
}

const veiledMessages = `"messages":[{"role":"user","content":"[NAME_1] was born in [DATE_1]"}]`

func TestSeededPrivacyVeilChecksSkipEachSettingTheSenderForwardsAsWritten(t *testing.T) {
	v := settingsVeil()
	for _, setting := range []string{
		`"max_tokens":2000`, `"max_completion_tokens":2000`, `"max_output_tokens":2000`, `"n":2000`, `"seed":2000`,
		`"temperature":2000`, `"top_p":2000`, `"top_k":2000`, `"min_p":2000`, `"frequency_penalty":2000`,
		`"presence_penalty":2000`, `"repetition_penalty":2000`, `"logit_bias":{"2000":-100}`, `"reasoning_effort":"2000"`,
		`"parallel_tool_calls":2000`, `"stream":2000`, `"stream_options":{"include_usage":2000}`, `"store":2000`,
		`"pod_only":2000`, `"provider":{"order":["Jane Doe"],"max_price":{"prompt":2000}}`,
		`"prompt_cache_key":"Jane Doe 2000"`, `"cache_salt":"Jane Doe"`, `"lane":"2000"`,
		`"generationConfig":{"maxOutputTokens":2000,"candidateCount":2000,"seed":2000,"temperature":2000,"topP":2000,"topK":2000,"presencePenalty":2000,"frequencyPenalty":2000,"thinkingConfig":{"thinkingBudget":2000}}`,
	} {
		body := []byte("{" + veiledMessages + "," + setting + "}")
		if field, held := v.HoldsJSON(body); held {
			t.Errorf("HoldsJSON(%s) = %q, want no detail held: the setting is forwarded as written", setting, field)
		}
		if err := v.Egress(body); err != nil {
			t.Errorf("Egress(%s) = %v, want it sent", setting, err)
		}
	}
}

func TestSeededPrivacyVeilChecksNameOnlyAFieldMorseWrites(t *testing.T) {
	v := settingsVeil()
	for body, want := range map[string]string{
		`{"messages":[{"role":"user","content":"Jane Doe"}],"max_tokens":2000}`:                         "messages",
		`{` + veiledMessages + `,"tool_choice":{"type":"function","note":"Jane Doe"}}`:                  "tool_choice",
		`{` + veiledMessages + `,"stop":["2000"]}`:                                                      "stop",
		`{` + veiledMessages + `,"generationConfig":{"maxOutputTokens":2000,"stopSequences":["2000"]}}`: "generationConfig",
		`{` + veiledMessages + `,"Jane Doe":"2000"}`:                                                    HeldInOther,
		`{` + veiledMessages + `,"user":"Jane Doe"}`:                                                    HeldInOther,
		`["Jane Doe"]`:      HeldInBody,
		`not json Jane Doe`: HeldInBody,
	} {
		field, held := v.HoldsJSON([]byte(body))
		if !held || field != want {
			t.Errorf("HoldsJSON(%s) = %q, %t, want %q", body, field, held, want)
		}
		var leak *Leak
		if err := v.Egress([]byte(body)); !errors.As(err, &leak) || !errors.Is(err, ErrLeak) || leak.Field != want {
			t.Errorf("Egress(%s) = %v, want a leak in %q", body, err, want)
		}
	}
}

func TestSeededPrivacyVeilChecksReadTheMessagesButNeverTheSettings(t *testing.T) {
	v := settingsVeil()
	settings := []string{`"max_tokens":2000`, `"max_completion_tokens":2000`, `"seed":2000`, `"n":2000`,
		`"temperature":2000`, `"top_p":2000`, `"prompt_cache_key":"Jane Doe"`, `"cache_salt":"2000"`,
		`"logit_bias":{"2000":1}`, `"generationConfig":{"maxOutputTokens":2000}`}
	said := []string{"[NAME_1] was born in [DATE_1]", "Jane Doe was born in [DATE_1]", "[NAME_1] was born in 2000", "Jane Doe"}
	for seed := range uint64(200) {
		r := rand.New(rand.NewPCG(seed, seed^0x5e771))
		fields := []string{}
		for _, i := range r.Perm(len(settings))[:r.IntN(len(settings)+1)] {
			fields = append(fields, settings[i])
		}
		text := said[r.IntN(len(said))]
		content, _ := json.Marshal(text)
		fields = append(fields, `"messages":[{"role":"user","content":`+string(content)+`}]`)
		r.Shuffle(len(fields), func(i, j int) { fields[i], fields[j] = fields[j], fields[i] })
		body := "{" + strings.Join(fields, ",") + "}"
		field, held := v.HoldsJSON([]byte(body))
		wantHeld := text != said[0]
		if held != wantHeld || held && field != "messages" {
			t.Fatalf("seed %d: HoldsJSON(%s) = %q, %t, want held %t in messages", seed, body, field, held, wantHeld)
		}
	}
}
