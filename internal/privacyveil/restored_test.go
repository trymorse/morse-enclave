package privacyveil

import (
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestARestoredNameALetterTouchesStaysHiddenInTheNextRequest(t *testing.T) {
	t.Log("intent: a reply that writes a letter against a placeholder keeps the placeholder, since the name put back inside a longer word is one the next request's Veil leaves for the provider to read (the report of Marcus Whitfields)")
	v := seededVeilOf([]string{"Marcus Whitfield, PIN 5000, lives by Jane. 姓名：张"},
		map[string]Type{"Marcus Whitfield": Name, "5000": Account, "Jane": Name, "张": Name})
	for reply, want := range map[string]string{
		"the [NAME_1]s":                  "the [NAME_1]s",
		"the [NAME_1]'s house":           "the Marcus Whitfield's house",
		"pre[NAME_1], [NAME_1]":          "pre[NAME_1], Marcus Whitfield",
		"_[NAME_1]_ and **[NAME_1]**":    "_[NAME_1]_ and **Marcus Whitfield**",
		"[NAME_1][NAME_2]":               "[NAME_1]Jane",
		"PIN 1[ACCOUNT_1] or 5[PHONE_1]": "PIN 1[ACCOUNT_1] or 5[PHONE_1]",
		"PIN [ACCOUNT_1]s":               "PIN 5000s",
		"[NAME_3]先生, [NAME_3]":           "[NAME_3]先生, 张",
		`[NAME_1]\u0073 [NAME_1]é`:       `Marcus Whitfield\u0073 [NAME_1]é`,
	} {
		wantReadWhereverCut(t, v, reply, want)
		sent := v.Substitute(want)
		for _, e := range v.Entities() {
			if strings.Contains(sent, e.Value) {
				t.Errorf("a reply of %q reads %q, and %q of it goes out again in %q", reply, want, e.Value, sent)
			}
		}
	}
}

func TestAReleasedNameALetterTouchesStaysHiddenInTheNextRequest(t *testing.T) {
	t.Log("intent: a tool call's arguments get a released value back only where the next request hides it again, judged on what the JSON says and not on how it is spelled, and list a placeholder left in as held")
	v := heroVeil()
	ask, err := ParseAsk(json.RawMessage(`{"release":[{"tool":"*","types":["*"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for reply, want := range map[string]string{
		`{"q":"[NAME_1]s"}`:                        `{"q":"[NAME_1]s"}`,
		`{"q":"[NAME_1]\u0073"}`:                   `{"q":"[NAME_1]\u0073"}`,
		`{"q":"\u00e9[NAME_1]"}`:                   `{"q":"\u00e9[NAME_1]"}`,
		`{"q":"\ud842\udfb7[NAME_1]\ud842\udfb7"}`: `{"q":"\ud842\udfb7Jane Doe\ud842\udfb7"}`,
		`{"q":"\ud835\udc00[NAME_1]"}`:             `{"q":"\ud835\udc00[NAME_1]"}`,
		`{"q":"[NAME_1]\ud835\udc00"}`:             `{"q":"[NAME_1]\ud835\udc00"}`,
		`{"q":"\n[NAME_1]\n"}`:                     `{"q":"\nJane Doe\n"}`,
		`{"[NAME_1]":"[NAME_1]","n":[NAME_1]}`:     `{"Jane Doe":"Jane Doe","n":"Jane Doe"}`,
		`{"q":"\[NAME_1]"}`:                        `{"q":"\[NAME_1]"}`,
	} {
		for cut := range len(reply) + 1 {
			r := v.ArgumentRestorer(ask.Releases("any"))
			if got := restoreAll(r, reply[:cut], reply[cut:]); got != want {
				t.Fatalf("%s cut at %d runs with %s, want %s", reply, cut, got, want)
			}
			if left := strings.Contains(want, "[NAME_1]"); left != slices.Contains(r.Held(), "[NAME_1]") {
				t.Fatalf("%s lists %v as held, want the placeholder left in listed: %t", reply, r.Held(), left)
			}
		}
	}
}

func TestAFieldThatGoesOnAfterItSettledNeverTouchesTheNameItEndedIn(t *testing.T) {
	t.Log("intent: a name sent when its reply turned to another field is still hidden in the next request should the field go on, whether with a letter or with another name (shrunk from a seeded run: 张 and then 田中太郎)")
	v := seededVeilOf([]string{"Jane Doe, 姓名：张, 田中太郎"}, map[string]Type{"Jane Doe": Name, "张": Name, "田中太郎": Name})
	for _, c := range []struct{ ends, settled, goesOn, want string }{
		{"for [NAME_1]", "Jane Doe", "s", " s"},
		{"for NAME_1", "Jane Doe", ", yes", ", yes"},
		{"for [NAME_2]", "张", "[NAME_3]", " 田中太郎"},
		{"for [NAME_1", "", "]s", "[NAME_1]s"},
		{"for her", "", "self", "self"},
	} {
		r := v.Restorer()
		r.Next(c.ends)
		if got := r.Settle(); got != c.settled {
			t.Errorf("%q settles as %q, want %q", c.ends, got, c.settled)
		}
		if got := restoreAll(r, c.goesOn); got != c.want {
			t.Errorf("%q goes on with %q as %q, want %q", c.ends, c.goesOn, got, c.want)
		}
	}
}

// why: none of these can spell a detail below or a part of one, so a detail found in the next request came from the Veil.
var besideAPlaceholder = []string{
	"", "", "", "s", "q", "Z", "9", "8", "_", "-", "'s", ".", ", ", " ", "\n", "/", "@", "+", "(", ")", "é", "\u0301", "я", "先生", "和", "さん", "ア", "ー",
	"씨", "ค", "𝐀", "𠮷", "👍", `\n`, `\u0073`, `\`, "%20", "%", "\x1b[31m", "[31m", "[", "]", "[NAM", "NAME_99", "**", "`",
}

var restoredDetails = map[string]Type{
	"Jane Doe": Name, "José Núñez": Name, "Doe Ferrer": Name, "Mark": Name, "张": Name, "田中太郎": Name, "アン": Name, "김민준": Name, "ใจดี": Name,
	"12 Main St, Apt 4": Address, "jane.doe+x@example.com": Email, "https://example.com/u/jane?tab=a b": URL,
	"(415) 555-0142": Phone, "+44 20 7146 0352": Phone, "4111 1111 1111 1111": Card, "512-44-7310": SSN, "2046": Account, "731": Secret,
	"postgres": Secret, "hunter2": Secret, "tr0ub4dor&3 x": Secret, "March 5, 1990": Date, "blue heron": PII,
}

func heldIn(v *Veil, text string) []string {
	var found []string
	folded := strings.ToLower(text)
	for _, e := range v.Entities() {
		spelled := []string{e.Value}
		if e.Type == Name {
			spelled = append(spelled, strings.Fields(e.Value)...)
		}
		for _, s := range spelled {
			if strings.Contains(folded, strings.ToLower(s)) {
				found = append(found, s)
			}
		}
	}
	return found
}

func drawReply(r *rand.Rand, placeholders []string) string {
	var reply strings.Builder
	for range 1 + r.IntN(6) {
		reply.WriteString(besideAPlaceholder[r.IntN(len(besideAPlaceholder))])
		placeholder := placeholders[r.IntN(len(placeholders))]
		if r.IntN(4) == 0 {
			placeholder = strings.Trim(placeholder, "[]")
		}
		reply.WriteString(placeholder)
		reply.WriteString(besideAPlaceholder[r.IntN(len(besideAPlaceholder))])
	}
	return reply.String()
}

func drawPieces(r *rand.Rand, text string) []string {
	var pieces []string
	for rest := []rune(text); len(rest) > 0; {
		n := 1 + r.IntN(min(len(rest), 12))
		pieces, rest = append(pieces, string(rest[:n])), rest[n:]
	}
	return pieces
}

func drawJSONString(r *rand.Rand, text string) string {
	var out strings.Builder
	for _, c := range text {
		plain, _ := json.Marshal(string(c))
		if c < 'A' || c > 'z' || c == '\\' {
			if r.IntN(2) == 0 {
				for _, unit := range utf16.Encode([]rune{c}) {
					fmt.Fprintf(&out, `\u%04x`, unit)
				}
				continue
			}
		}
		out.Write(plain[1 : len(plain)-1])
	}
	return `"` + out.String() + `"`
}

func settledAtRandom(r *rand.Rand, restorer *Restorer, pieces []string) string {
	var out strings.Builder
	for _, piece := range pieces {
		out.WriteString(restorer.Next(piece))
		if r.IntN(3) == 0 {
			out.WriteString(restorer.Settle())
		}
	}
	return out.String() + restorer.Flush()
}

func wantHiddenAgain(t *testing.T, v *Veil, seed uint64, wrote, read string) {
	t.Helper()
	sent := RewriteText(read, v.Substitute)
	if held := heldIn(v, sent); len(held) > 0 {
		t.Fatalf("seed %d: the model wrote %q, which reads %q and goes out again as %q with %q in it", seed, wrote, read, sent, held)
	}
}

const restoredReplies = 3000

func TestNoDetailTheVeilPutsBackGoesOutInTheNextRequest(t *testing.T) {
	t.Logf("intent: no detail the Veil puts back into a reply, or releases into a tool call, goes out in the next request, whatever the model writes against its placeholder and whatever pieces the reply comes in, in %d seeded replies", restoredReplies)
	v := seededVeilOf(slices.Sorted(maps.Keys(restoredDetails)), restoredDetails)
	placeholders := slices.Sorted(maps.Values(placeholdersOf(v)))
	ask, err := ParseAsk(json.RawMessage(`{"release":[{"tool":"*","types":["*","SSN","CARD","ACCOUNT","SECRET"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	putBack := 0
	for seed := range uint64(restoredReplies) {
		r := rand.New(rand.NewPCG(seed, 12352))
		reply := drawReply(r, placeholders)
		shown := restoreAll(v.Restorer(), reply)
		if got := restoreAll(v.Restorer(), drawPieces(r, reply)...); got != shown {
			t.Fatalf("seed %d: %q in pieces reads %q, whole %q", seed, reply, got, shown)
		}
		wantHiddenAgain(t, v, seed, reply, shown)
		if len(heldIn(v, shown)) > 0 {
			putBack++
		}
		wantHiddenAgain(t, v, seed, reply, settledAtRandom(r, v.Restorer(), drawPieces(r, reply)))

		arguments := `{"to":` + drawJSONString(r, reply) + `}`
		released := restoreAll(v.ArgumentRestorer(ask.Releases("any")), arguments)
		if got := restoreAll(v.ArgumentRestorer(ask.Releases("any")), drawPieces(r, arguments)...); got != released {
			t.Fatalf("seed %d: %s in pieces runs with %s, whole %s", seed, arguments, got, released)
		}
		var call struct{ To string }
		if err := json.Unmarshal([]byte(released), &call); err != nil {
			t.Fatalf("seed %d: %s runs with %s, which is not JSON: %v", seed, arguments, released, err)
		}
		wantHiddenAgain(t, v, seed, arguments, call.To)
	}
	if putBack < restoredReplies/2 {
		t.Errorf("%d of %d replies had a detail put back, want at least half", putBack, restoredReplies)
	}
}
