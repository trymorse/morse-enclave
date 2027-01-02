package privacyveil

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var heldDetails = map[string]Type{
	"Jane Doe": Name, "José Núñez": Name, "12 Main St, Apt 4": Address, "jane.doe+x@example.com": Email,
	"https://example.com/u/jane?tab=a b": URL, "(415) 555-0199": Phone, "512-44-7810": SSN, "4111 1111 1111 1111": Card,
	"000123456789": Account, "March 5, 1990": Date, "tr0ub4dor&3 x": Secret, "blue heron": PII,
}

func placeholdersOf(v *Veil) map[string]string {
	of := map[string]string{}
	for _, e := range v.Entities() {
		of[e.Value] = e.Placeholder
	}
	return of
}

var colourCodes = []string{
	"\x1b[31m", "\x1b[1;38;5;196m", "\x1b[01;31m\x1b[K", "\x1b[0m", `\x1b[31m`, `\u001b[31m`, `\033[1;31m`, `\e[31m`, `%1B%5B31m`,
	"[31m", "[01;31m[K", "^[[31m",
}

var escapesBefore = append([]string{
	`\n`, `\t`, `\r`, `\r\n`, `\b`, `\f`, `\v`, `\\n`, `\\\\t`, `\u00a0`, `\u2028`, `\ud83d\ude00`, `\U0001f600`, `\u{1f600}`,
	`\xa0`, `\xc2\xa0`, `\302\240`, `%20`, `%0A`, `%0a`, `%C2%A0`, `%2520`, `%5Cn`, `%09`, `%2C`,
}, colourCodes...)

type writing struct {
	before, after string
	spell         func(string) string
	byteForByte   bool
}

func asIs(s string) string { return s }

func everyByte(prefix string) func(string) string {
	return func(s string) string {
		var out strings.Builder
		for _, b := range []byte(s) {
			fmt.Fprintf(&out, prefix+"%02x", b)
		}
		return out.String()
	}
}

func asciiJSON(s string) string {
	quoted := strconv.QuoteToASCII(s)
	return quoted[1 : len(quoted)-1]
}

var writings = map[string]writing{
	"as it is":             {spell: asIs, byteForByte: true},
	"in a link's path":     {spell: url.PathEscape, byteForByte: true},
	"in a link's query":    {spell: url.QueryEscape, byteForByte: true},
	"in a link twice over": {spell: func(s string) string { return url.PathEscape(url.PathEscape(s)) }, byteForByte: true},
	// why: this lowers the detail's letters too, so it is the same detail only where case does not tell details apart.
	"in lower-case hex":    {spell: func(s string) string { return strings.ToLower(url.PathEscape(s)) }},
	"every byte in a link": {spell: everyByte("%%"), byteForByte: true},
	"every byte in code":   {spell: everyByte(`\x`), byteForByte: true},
	"in ASCII JSON":        {spell: asciiJSON, byteForByte: true},
	"coloured":             {before: "\x1b[31m", spell: asIs, after: "\x1b[0m", byteForByte: true},
	"partly coloured":      {spell: func(s string) string { return s[:2] + "\x1b[1m" + s[2:] }, byteForByte: true},
}

type said struct {
	text, veiled string
	details      int
}

func (s *said) add(written, veiled string) { s.text, s.veiled = s.text+written, s.veiled+veiled }

func (s said) check(t *testing.T, v *Veil) {
	t.Helper()
	if got := v.Substitute(s.text); got != s.veiled {
		t.Fatalf("Substitute(%q) = %q, want %q", s.text, got, s.veiled)
	}
	for text, want := range map[string]bool{s.text: s.details > 0, s.veiled: false} {
		body, err := json.Marshal(map[string]any{"messages": []any{map[string]any{"role": "user", "content": text}}})
		if err != nil {
			t.Fatal(err)
		}
		if refused := errors.Is(v.Egress(body), ErrLeak); refused != want {
			t.Fatalf("the last check on %q refused it: %t, want %t", text, refused, want)
		}
	}
}

func TestVeilHidesADetailBehindEachEscapeInEachWriting(t *testing.T) {
	t.Log("intent: a detail behind a written escape, a URL escape, a written no-break space or a terminal colour code, or written with URL escapes, is replaced, and the last check refuses one that is not (the backlog's two reports of names a vendor could read)")
	v := seededVeilOf(slices.Sorted(maps.Keys(heldDetails)), heldDetails)
	of := placeholdersOf(v)
	tried := 0
	for detail, typ := range heldDetails {
		for _, w := range writings {
			if !w.byteForByte && typ.keying() == byBytes {
				continue
			}
			for _, before := range escapesBefore {
				for _, lead := range []string{"", "hi", "x=1", `C:\logs `} {
					s := said{details: 1}
					s.add(lead+before+w.before, lead+before+w.before)
					s.add(w.spell(detail), of[detail])
					s.add(w.after+" ok", w.after+" ok")
					s.check(t, v)
					tried++
				}
			}
		}
	}
	t.Logf("%d texts tried", tried)
}

const escapedChats = 3000

func TestVeilHidesEveryDetailAndNothingElseInEscapedText(t *testing.T) {
	t.Logf("intent: in text full of escapes each detail and nothing else is replaced, and a veiled text is never refused, in %d seeded chats", escapedChats)
	v := seededVeilOf(slices.Sorted(maps.Keys(heldDetails)), heldDetails)
	of := placeholdersOf(v)
	details, spelled := slices.Sorted(maps.Keys(heldDetails)), slices.Sorted(maps.Keys(writings))
	plain := []string{"hello", "Janet", "naïve", `C:\new\table`, "50% off", "[1] see", `\alpha`, "100%", "a_b", "日本語", `"quoted"`, "%zz", `\x4`, "[NAME_1]"}
	gaps := append([]string{" ", ", ", "\n", "/", "=", "("}, escapesBefore...)
	for seed := range uint64(escapedChats) {
		r := rand.New(rand.NewPCG(seed, 9912))
		var s said
		for range 1 + r.IntN(8) {
			gap := gaps[r.IntN(len(gaps))]
			s.add(" "+gap, " "+gap)
			w := writings[spelled[r.IntN(len(spelled))]]
			detail := details[r.IntN(len(details))]
			if r.IntN(3) == 0 || !w.byteForByte && heldDetails[detail].keying() == byBytes {
				word := plain[r.IntN(len(plain))]
				s.add(word, word)
				continue
			}
			s.details++
			s.add(w.before+w.spell(detail)+w.after, w.before+of[detail]+w.after)
		}
		s.check(t, v)
	}
}

func TestVeilOfADetailFoundOnlyInItsEscapedWriting(t *testing.T) {
	t.Log("intent: a detail the filter found only as a link or a log writes it is replaced there and wherever it is written plainly")
	for _, c := range []struct {
		found       string
		typ         Type
		chat, sent  string
		again, hide string
	}{
		{"Jane%20Doe", Name, "see x?q=hi%20Jane%20Doe", "see x?q=hi%20[NAME_1]", `log\nJane Doe or Jane`, `log\n[NAME_1] or [NAME_1]`},
		{"jane%40example.com", Email, "to%20jane%40example.com", "to%20[EMAIL_1]", "Jane@Example.com", "[EMAIL_1]"},
		{"415%20555%200199", Phone, "call%20415%20555%200199", "call%20[PHONE_1]", "call 415-555-0199", "call [PHONE_1]"},
		{"March%205%2C%201990", Date, "born%20March%205%2C%201990", "born%20[DATE_1]", "March 5, 1990", "[DATE_1]"},
		{"https://x.com/a%20b", URL, "go https://x.com/a%20b", "go [URL_1]", "u=https%3A%2F%2Fx.com%2Fa%2520b", "u=[URL_1]"},
		{"nJane Doe", Name, `log\nJane Doe`, `log\[NAME_1]`, "Jane Doe", "[NAME_1]"},
	} {
		v := seededVeilOf([]string{c.chat}, map[string]Type{c.found: c.typ})
		for text, want := range map[string]string{c.chat: c.sent, c.again: c.hide} {
			if got := v.Substitute(text); got != want {
				t.Errorf("found %q: Substitute(%q) = %q, want %q", c.found, text, got, want)
			}
		}
		if got := v.Entities()[0].Value; got != c.found {
			t.Errorf("found %q: a reply gets back %q, want it as the chat wrote it", c.found, got)
		}
	}
}

func TestVeilGivesBackEachWritingItWasGiven(t *testing.T) {
	t.Log("intent: a name the filter found both in a link and in words goes back into each as the chat wrote it")
	text := "open https://x.com/Jane%20Doe for Jane Doe"
	v := seededVeilOf([]string{text}, map[string]Type{"Jane%20Doe": Name, "Jane Doe": Name})
	sent := v.Substitute(text)
	if strings.Contains(sent, "Jane") {
		t.Fatalf("Substitute(%q) = %q, which still shows the name", text, sent)
	}
	if got := restoreAll(v.Restorer(), sent); got != text {
		t.Fatalf("restored %q, want %q", got, text)
	}
}

func wantNumberFound(t *testing.T, number string, typ Type, before string, w writing) {
	t.Helper()
	text := "it is" + before + w.before + w.spell(number) + w.after + " ok"
	v, veiled := validatedVeil(text), placeholder(typ, 1)
	if got, want := v.Substitute(text), "it is"+before+w.before+veiled+w.after+" ok"; got != want {
		t.Fatalf("Substitute(%q) = %q, want %q", text, got, want)
	}
	if got := v.Substitute("again " + number); got != "again "+veiled {
		t.Fatalf("found in %q: %q is sent again as %q", text, number, got)
	}
}

func TestValidatedFindsANumberBehindOrSplitByEscapes(t *testing.T) {
	t.Log("intent: an SSN or card number the filter missed is found behind an escape or a colour code, and with URL escapes between its digits")
	numbers := map[string]Type{"512-44-7810": SSN, "4111 1111 1111 1111": Card, "5555-5555-5555-4444": Card, "4111111111111111": Card}
	// why: a card or SSN is told by the spaces and dashes it is printed with, and a query writes + for a space.
	printed := maps.Clone(writings)
	delete(printed, "in a link's query")
	for number, typ := range numbers {
		for _, w := range printed {
			for _, before := range escapesBefore {
				wantNumberFound(t, number, typ, before, w)
			}
		}
	}
	text := `my ssn is\xa0512447810 ok`
	if got := validatedVeil(text).Substitute(text); got != `my ssn is\xa0[SSN_1] ok` {
		t.Fatalf("an undashed SSN behind an escape is sent as %q", got)
	}
}

func TestVeilSkipsANumberTheChatWritesBehindAnEscape(t *testing.T) {
	t.Log("intent: a placeholder the chat wrote itself behind an escape never stands for a detail")
	for _, own := range []string{`fill in\nNAME_1`, "fill%20NAME_1", "\x1b[31mNAME_1", `\xa0NAME_1\xa0`, "[NAME_1]", "NAME_1"} {
		v := seededVeilOf([]string{own + " for Jane Doe"}, map[string]Type{"Jane Doe": Name})
		if got := v.Entities()[0].Placeholder; got != "[NAME_2]" {
			t.Errorf("the chat wrote %q and its name is veiled as %s, want [NAME_2]", own, got)
		}
	}
}

func wantReadWhereverCut(t *testing.T, v *Veil, reply, want string) {
	t.Helper()
	for cut := range len(reply) + 1 {
		if got := restoreAll(v.Restorer(), reply[:cut], reply[cut:]); got != want {
			t.Fatalf("%q cut at %d reads %q, want %q", reply, cut, got, want)
		}
	}
}

func TestVeilPutsBackABarePlaceholderBehindEachEscape(t *testing.T) {
	t.Log("intent: a placeholder a model writes without its brackets right behind a written escape reads as the detail, wherever the reply is cut, and a tool call still runs with it as written (the backlog's report of \\nNAME_1)")
	v := seededVeilOf(slices.Sorted(maps.Keys(heldDetails)), heldDetails)
	for detail, placeholder := range placeholdersOf(v) {
		bare := strings.Trim(placeholder, "[]")
		for _, before := range escapesBefore {
			for _, lead := range []string{"", "hi", "x=1", `C:\logs `} {
				reply := lead + before + bare + `\n ok`
				wantReadWhereverCut(t, v, reply, lead+before+detail+`\n ok`)
				arguments := v.ArgumentRestorer(nil)
				if got := restoreAll(arguments, reply); got != reply || !slices.Equal(arguments.Held(), []string{placeholder}) {
					t.Fatalf("a tool call of %q runs with %q and lists %q as held, want it as written and %s listed", reply, got, arguments.Held(), placeholder)
				}
			}
		}
	}
}

var insideLongerWords = []string{"MYNAME_1", `\newNAME_1`, "x20NAME_1", "20PHONE_1", "31mNAME_1", "u00a0NAME_1", "%2NAME_1", `C:\logs_NAME_1`, "NAME_12"}

func TestVeilLeavesABarePlaceholderInsideALongerWord(t *testing.T) {
	t.Log("intent: a placeholder without its brackets inside a longer word stays as the model wrote it, also where what stands before it only looks like the end of an escape")
	v := seededVeilOf(slices.Sorted(maps.Keys(heldDetails)), heldDetails)
	for _, reply := range insideLongerWords {
		wantReadWhereverCut(t, v, reply, reply)
	}
}

const escapedReplies = 3000

func TestVeilPutsBackEveryPlaceholderAndNothingElseInAnEscapedReply(t *testing.T) {
	t.Logf("intent: in a reply full of escapes each placeholder, bracketed or bare, reads as its detail and nothing else changes, whatever pieces it comes in, in %d seeded replies", escapedReplies)
	v := seededVeilOf(slices.Sorted(maps.Keys(heldDetails)), heldDetails)
	of, details := placeholdersOf(v), slices.Sorted(maps.Keys(heldDetails))
	words := append([]string{"hello", "naïve", `C:\new\table`, "50% off", "[1] see", "HELLO", "[NAME_", "日本語", "%zz", `\x4`}, insideLongerWords...)
	gaps := append([]string{" ", ", ", "\n", "/", "=", "("}, escapesBefore...)
	for seed := range uint64(escapedReplies) {
		r := rand.New(rand.NewPCG(seed, 10107))
		var s said
		for range 1 + r.IntN(8) {
			gap := " " + gaps[r.IntN(len(gaps))]
			s.add(gap, gap)
			detail := details[r.IntN(len(details))]
			switch r.IntN(4) {
			case 0:
				// why: spaced, since ^[[31m and 31m make a colour code of what is left once the first is read.
				word := " " + words[r.IntN(len(words))]
				s.add(word, word)
			case 1:
				s.add(detail, of[detail])
			default:
				s.add(detail, strings.Trim(of[detail], "[]"))
			}
		}
		var pieces []string
		for rest := s.veiled; rest != ""; {
			n := 1 + r.IntN(min(len(rest), 12))
			pieces, rest = append(pieces, rest[:n]), rest[n:]
		}
		if got := restoreAll(v.Restorer(), pieces...); got != s.text {
			t.Fatalf("seed %d: %q reads %q, want %q", seed, pieces, got, s.text)
		}
	}
}

func TestVeilNeverRefusesATextItHasVeiled(t *testing.T) {
	t.Log("intent: a chat the veil has replaced every detail of is never refused, whatever broken escapes it holds, in 20000 seeded texts")
	v := seededVeilOf([]string{"Jane Doe, 20 May, 415-555-0199, x1"}, map[string]Type{"Jane Doe": Name, "20 May": Date, "415-555-0199": Phone, "x1": Secret})
	bits := []string{`\`, "%", "\x1b", "[", "]", "{", "}", "u", "x", "n", "m", "K", ";", "0", "1", "2", "31", "5", "a0", "41", "Jane", "Doe", "Jane Doe", "20 May",
		"4155550199", "415", "555", "x1", " ", "+", "-", "é", "\xff", "[NAME_1]"}
	for seed := range uint64(20000) {
		r := rand.New(rand.NewPCG(seed, 9939))
		var b strings.Builder
		for range r.IntN(14) {
			b.WriteString(bits[r.IntN(len(bits))])
		}
		if sent := v.Substitute(b.String()); v.Holds(sent) {
			t.Fatalf("seed %d: %q is veiled as %q, which the last check refuses", seed, b.String(), sent)
		}
	}
}

func TestVeilReadsAMegabyteOfEscapes(t *testing.T) {
	t.Log("intent: one chat of a long run of escapes cannot hold a server core: were each read from the start of its run, this would outlast the suite's time limit")
	v := seededVeilOf([]string{"Jane Doe"}, map[string]Type{"Jane Doe": Name})
	for _, run := range []string{`\`, "%25", "%", "\x1b[", "[1", `\x`, `\u{`, "\x1b[0m", `\u001b[1`, `%1B[1`, `\xe2\\`, "[1;"} {
		text := strings.Repeat(run, 1<<20/len(run))
		if got := v.Substitute(text + " Jane Doe"); got != text+" [NAME_1]" {
			t.Errorf("a megabyte of %q hides the name after it, which is sent", run)
		}
	}
}
