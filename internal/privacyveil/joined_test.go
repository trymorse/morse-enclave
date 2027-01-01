package privacyveil

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
)

func TestVeilHidesANameWrittenStraightIntoANumber(t *testing.T) {
	t.Log("intent: a chat with a hidden name and a hidden number written with nothing between them is sent with both replaced, not refused (the backlog's report of Jane4155550199)")
	v := seededVeilOf([]string{"Jane Doe, 415-555-0199"}, map[string]Type{"Jane Doe": Name, "415-555-0199": Phone})
	for text, want := range map[string]string{
		"call Jane4155550199 now":           "call [NAME_1][PHONE_1] now",
		"call Jane Doe4155550199 now":       "call [NAME_1][PHONE_1] now",
		"call 415-555-0199Jane Doe now":     "call [PHONE_1][NAME_1] now",
		"call jane doe(415) 555-0199Jane":   "call [NAME_1][PHONE_1][NAME_1]",
		`log\nJane4155550199\tok`:           `log\n[NAME_1][PHONE_1]\tok`,
		"?q=Jane%20Doe415%20555%200199":     "?q=[NAME_1][PHONE_1]",
		"up 100%4155550199J%61ne":           "up 100%[PHONE_1][NAME_1]",
		"call Janet4155550199 now":          "call Janet[PHONE_1] now",
		"send mark_Jane4155550199 to Janet": "send mark_Jane[PHONE_1] to Janet",
	} {
		s := said{text: text, veiled: want, details: 1}
		s.check(t, v)
	}
}

// why: a word or a short number is told from the letters or digits it touches only where another detail's placeholder
// parts them, so every second detail of a run is one of these.
var foundAgainstAnything = []string{
	"(415) 555-0199", "512-44-7810", "4111 1111 1111 1111", "000123456789", "tr0ub4dor&3 x", "jane.doe+x@example.com",
}

func drawWriting(r *rand.Rand, spelled []string, detail string) writing {
	w := writings[spelled[r.IntN(len(spelled))]]
	if r.IntN(3) > 0 || !w.byteForByte && heldDetails[detail].keying() == byBytes {
		return writings["as it is"]
	}
	return w
}

const joinedChats = 3000

func TestVeilHidesEveryDetailOfARunOfWordsAndNumbers(t *testing.T) {
	t.Logf("intent: however many names, numbers, keys and other details a chat runs together, each is replaced, the chat is sent, and a reply that repeats it reads as the chat wrote it, in %d seeded chats", joinedChats)
	typed := maps.Clone(heldDetails)
	typed["2046"] = Account
	all := slices.Sorted(maps.Keys(typed))
	v := seededVeilOf(all, typed)
	of, kinds, spelled := placeholdersOf(v), [][]string{all, foundAgainstAnything}, slices.Sorted(maps.Keys(writings))
	gaps := append([]string{" ", ", ", "\n", "="}, escapesBefore...)
	for seed := range uint64(joinedChats) {
		r := rand.New(rand.NewPCG(seed, 10106))
		var s, asWritten said
		for i := range 1 + r.IntN(8) {
			detail := kinds[i%2][r.IntN(len(kinds[i%2]))]
			w, gap := drawWriting(r, spelled, detail), ""
			if r.IntN(4) == 0 {
				gap = gaps[r.IntN(len(gaps))]
			}
			s.add(gap+w.before+w.spell(detail)+w.after, gap+w.before+of[detail]+w.after)
			asWritten.add(gap+detail, gap+of[detail])
			s.details, asWritten.details = i+1, i+1
		}
		s.check(t, v)
		asWritten.check(t, v)
		if got := restoreAll(v.Restorer(), asWritten.veiled); got != asWritten.text {
			t.Fatalf("seed %d: a reply of %q reads %q, want %q", seed, asWritten.veiled, got, asWritten.text)
		}
	}
}

var longNumbers = map[string]Type{
	"4111 1111 1111 1111": Card, "5555-5555-5555-4444": Card, "378282246310005": Card, "512-44-7810": SSN,
	"(415) 555-0199": Phone, "+44 20 7946 0958": Phone, "867-5309": Phone, "000123456789": Account, "48392017": Secret,
}

const mostDigitsBeside = 2

func digitsBeside() []string {
	all := []string{""}
	for n, from := 1, 0; n <= mostDigitsBeside; n++ {
		longest := all[from:]
		from = len(all)
		for _, digits := range longest {
			for d := range 10 {
				all = append(all, fmt.Sprint(digits, d))
			}
		}
	}
	return all
}

func TestVeilHidesALongNumberAReplyWroteDigitsAgainst(t *testing.T) {
	t.Logf("intent: a hidden number of seven digits or more that a reply wrote digits against, such as 1[CARD_1], is a placeholder again in the next request, and the last check refuses it as it was written, for every run of up to %d digits on each side (the security review's report of a whole card sent back)", mostDigitsBeside)
	numbers, beside := slices.Sorted(maps.Keys(longNumbers)), digitsBeside()
	v := seededVeilOf(numbers, longNumbers)
	of, tried := placeholdersOf(v), 0
	for _, number := range numbers {
		for _, before := range beside {
			for _, after := range beside {
				reply := "Ref " + before + of[number] + after + "."
				said{text: restoreAll(v.Restorer(), reply), veiled: reply, details: 1}.check(t, v)
				tried++
			}
		}
	}
	t.Logf("%d replies tried", tried)
}

func TestVeilHidesNumbersAReplyWroteAgainstEachOther(t *testing.T) {
	t.Log("intent: hidden numbers a reply wrote with nothing between them, such as [CARD_1][PHONE_1], are placeholders again in the next request, and one of fewer than seven digits beside a longer one goes with it instead of the last check refusing the chat")
	typed := maps.Clone(longNumbers)
	typed["2046"], typed["731"] = Account, Secret
	numbers := slices.Sorted(maps.Keys(typed))
	v := seededVeilOf(numbers, typed)
	of := placeholdersOf(v)
	for _, long := range slices.Sorted(maps.Keys(longNumbers)) {
		for _, other := range numbers {
			for _, reply := range []string{of[long] + of[other], of[other] + of[long], of[other] + of[long] + of[other]} {
				said{text: restoreAll(v.Restorer(), reply), veiled: reply, details: 1}.check(t, v)
			}
		}
	}
}

var keysAndEmails = map[string]Type{
	"sk-aQ7xZ4mK9tRb": Secret, "Passw0rd!2024": Secret, "hunter2": Secret, "9f86d081884c7d65": Secret, "qmzxwvtrbnplkjhg": Secret,
	"correct horse battery staple": Secret, "jane@doe.io": Email, "José.Núñez+7@example.com": Email,
}

func charactersBeside() []string {
	all := []string{"", "_", "é", "я", "\u0301", "张", "ア", "김", "ก"}
	for c := range rune(128) {
		if unicode.IsLetter(c) || unicode.IsDigit(c) {
			all = append(all, string(c))
		}
	}
	return all
}

func TestVeilHidesAKeyOrEmailAReplyWroteACharacterAgainst(t *testing.T) {
	t.Log("intent: a hidden key, passphrase or email that a reply wrote a letter, digit or underscore against, such as x[SECRET_1], is a placeholder again in the next request, and the last check refuses it as it was written, for every ASCII one and a few others on each side (the report of an API key sent back out)")
	details, beside := slices.Sorted(maps.Keys(keysAndEmails)), charactersBeside()
	v := seededVeilOf(details, keysAndEmails)
	of, tried := placeholdersOf(v), 0
	for _, detail := range details {
		for _, before := range beside {
			for _, after := range beside {
				reply := "Use " + before + of[detail] + after + "."
				said{text: restoreAll(v.Restorer(), reply), veiled: reply, details: 1}.check(t, v)
				tried++
			}
		}
	}
	t.Logf("%d replies tried", tried)
}

func TestVeilHidesDetailsAReplyWroteAgainstAKeyOrEmail(t *testing.T) {
	t.Log("intent: a name, a short number or any other hidden detail that a reply wrote against a hidden key or email, such as [NAME_1][SECRET_1], is a placeholder again in the next request instead of the last check refusing the chat")
	typed := maps.Clone(keysAndEmails)
	maps.Copy(typed, heldDetails)
	typed["2046"], typed["731"], typed["postgres"] = Account, Secret, Secret
	details := slices.Sorted(maps.Keys(typed))
	v := seededVeilOf(details, typed)
	of := placeholdersOf(v)
	for _, key := range slices.Sorted(maps.Keys(keysAndEmails)) {
		for _, other := range details {
			for _, reply := range []string{of[key] + of[other], of[other] + of[key], of[other] + of[key] + of[other]} {
				said{text: restoreAll(v.Restorer(), reply), veiled: reply, details: 1}.check(t, v)
			}
		}
	}
}

func TestVeilLeavesAWordInsideALongerOne(t *testing.T) {
	t.Log("intent: a person called Mark never rewrites mark_done, and neither does a secret that is a word or shorter than seven characters rewrite a longer word it is part of, while a secret of seven characters with a digit in it, or of sixteen letters, is hidden there too, and an email with no @ in it is a word as well")
	v := seededVeilOf([]string{"Mark (admin): postgres, my_password, s3cr3t, s3cr3t7, abcdefghijklmno, zbcdefghijklmnop"}, map[string]Type{
		"Mark": Name, "admin": Email, "postgres": Secret, "my_password": Secret, "s3cr3t": Secret, "s3cr3t7": Secret, "abcdefghijklmno": Secret,
		"zbcdefghijklmnop": Secret,
	})
	for text, want := range map[string]string{
		"Mark called mark_done and Markdown":  "[NAME_1] called mark_done and Markdown",
		"administrator told admin":            "administrator told [EMAIL_1]",
		"postgresql://postgres@db":            "postgresql://[SECRET_1]@db",
		"my_password_hash is my_password":     "my_password_hash is [SECRET_2]",
		"s3cr3ts and s3cr3t":                  "s3cr3ts and [SECRET_3]",
		"s3cr3t7s and s3cr3t7":                "[SECRET_4]s and [SECRET_4]",
		"abcdefghijklmnos, abcdefghijklmno":   "abcdefghijklmnos, [SECRET_5]",
		"zbcdefghijklmnops, zbcdefghijklmnop": "[SECRET_6]s, [SECRET_6]",
	} {
		said{text: text, veiled: want, details: 1}.check(t, v)
	}
}

func TestVeilLeavesAShortNumberInsideALongerOne(t *testing.T) {
	t.Log("intent: a hidden number of six digits or fewer is hidden where it stands alone and never inside another number, which chance would often put it in, while one of seven is hidden in both")
	v := seededVeilOf([]string{"pin 5000, code 483920 and line 8675309"}, map[string]Type{"5000": Account, "483920": Account, "8675309": Phone})
	for text, want := range map[string]string{
		"a 50000 budget for pin 5000":   "a 50000 budget for pin [ACCOUNT_1]",
		"order 1483920 has code 483920": "order 1483920 has code [ACCOUNT_2]",
		"order 18675309, line 8675309":  "order 1[PHONE_1], line [PHONE_1]",
	} {
		said{text: text, veiled: want, details: 1}.check(t, v)
	}
}

func TestVeilHidesACardOnlyAColourCodePartsFromAnotherNumber(t *testing.T) {
	t.Log("intent: a card is hidden, and the numbers beside it sent, when only a terminal colour code stands between them, however its digits are written (the backlog's report of a log's paid 1, a colour reset and a card written in \\u escapes)")
	printed := maps.Clone(writings)
	// why: a card is told by the spaces and dashes it is printed with, and a query writes + for a space.
	delete(printed, "in a link's query")
	printed["every byte in JSON"] = writing{spell: everyByte(`\u00`)}
	for _, card := range []string{"4012888888881881", "5555 5555 5555 4444", "3782-822463-10005", "40 1288 8888 881881"} {
		for _, w := range printed {
			for _, code := range colourCodes {
				for _, beside := range [][2]string{{"1", ""}, {"", "1"}, {"2027", "12"}} {
					s := said{details: 1}
					s.add("paid "+beside[0]+code+w.before, "paid "+beside[0]+code+w.before)
					s.add(w.spell(card), "[CARD_1]")
					s.add(w.after+code+beside[1]+" ok", w.after+code+beside[1]+" ok")
					s.check(t, validatedVeil(s.text))
				}
			}
		}
	}
	longer := "id " + everyByte(`\u00`)("41111111111111111111") + " ok"
	if got := validatedVeil(longer).Substitute(longer); got != longer {
		t.Errorf("a longer number no colour code parts is sent as %q, want it as written", got)
	}
}

type issuer struct {
	opens  string
	length int
}

var issuers = []issuer{{"4", 13}, {"4", 16}, {"4", 19}, {"51", 16}, {"55", 16}, {"2221", 16}, {"34", 15}, {"37", 15}, {"6011", 16}, {"65", 17},
	{"3528", 16}, {"305", 14}, {"36", 14}, {"38", 18}, {"62", 19}}

func drawDigits(r *rand.Rand, opens string, length int) string {
	for len(opens) < length {
		opens += string(rune('0' + r.IntN(10)))
	}
	return opens
}

func drawCard(r *rand.Rand) string {
	from := issuers[r.IntN(len(issuers))]
	digits, sum := drawDigits(r, from.opens, from.length-1), 0
	for i := range digits {
		n := int(digits[len(digits)-1-i] - '0')
		if i%2 == 0 {
			n = n/5 + n*2%10
		}
		sum += n
	}
	digits += string(rune('0' + (10-sum%10)%10))
	separator := []string{"", " ", "-"}[r.IntN(3)]
	return strings.Join([]string{digits[:4], digits[4:8], digits[8:12], digits[12:]}, separator)
}

var digitWritings = [][]string{{"%c"}, {"%%%x", `\x%x`, `\0%o`, `\u00%x`, `\\u00%x`, `\u{%x}`}, {"%%25%x"}}

var readAsNothing = []string{"\x1b[31m", "\x1b[01;31m\x1b[K", "\x1b[0m", "[31m"}

func drawWritten(r *rand.Rand, number string, writings []string, coloured int) string {
	parts := strings.Split(number, "")
	for i, c := range number {
		parts[i] = fmt.Sprintf(writings[r.IntN(len(writings))], c)
	}
	if len(parts) > 1 {
		for range coloured {
			parts[r.IntN(len(parts)-1)] += readAsNothing[r.IntN(len(readAsNothing))]
		}
	}
	return strings.Join(parts, "")
}

var placeholderOfACard = regexp.MustCompile(`\[CARD_\d\]`)

const cardsBesideNumbers = 3000

func TestVeilSendsNoDigitOfACardAColourCodePartsFromAnyNumber(t *testing.T) {
	t.Logf("intent: a card is hidden whole whenever a terminal colour code stands between it and the digits before and after it, whatever the digits and whether written plainly or in escapes, in %d seeded texts", cardsBesideNumbers)
	for seed := range uint64(cardsBesideNumbers) {
		r := rand.New(rand.NewPCG(seed, 10127))
		// why: a twice-encoded 9 beside a plain card also reads as 39 and the card, which can spell a longer card.
		beside := func() string {
			return drawWritten(r, drawDigits(r, "", 2+r.IntN(5)), digitWritings[r.IntN(2)], r.IntN(2))
		}
		code := func() string { return colourCodes[r.IntN(len(colourCodes))] }
		card := drawWritten(r, drawCard(r), digitWritings[r.IntN(3)], r.IntN(3))
		before, after := "paid "+beside()+code(), code()+beside()+" ok"
		text := before + card + after
		sent := validatedVeil(text).Substitute(text)
		at := placeholderOfACard.FindStringIndex(sent)
		if at == nil || !strings.HasPrefix(before, sent[:at[0]]) || !strings.HasSuffix(after, sent[at[1]:]) {
			t.Fatalf("seed %d: %q is sent as %q, want the card %q hidden whole", seed, text, sent, card)
		}
	}
}

func scannedVeil(texts ...string) *Veil {
	segments := make([]Segment, len(texts))
	spans := make([][]Span, len(texts))
	for i, text := range texts {
		segments[i] = Segment{Text: text, Literal: true}
		spans[i] = merge(nil, Validated(text))
	}
	return New(segments, spans)
}

var escapedColourCodes = []string{
	`\u001b[1m`, `\u001b[31m`, `\u001b[0m`, `\u001b[1;38;5;196m`, `\u001b[01;31m\u001b[K`,
	`\x1b[1m`, `\x1b[31m`, `\033[1;31m`, `\e[31m`, `\E[31m`, `\\u001b[1m`, `\u{1b}[31m`,
	`\U0000001b[31m`, `%1B[31m`, `%1b[1m`, `%1B%5B31m`,
}

func TestVeilHidesANumberSplitByAnEscapedColourCode(t *testing.T) {
	t.Log("intent: a card or Social Security number split by a terminal colour code whose ESC is written as an escape is hidden whole")
	cases := []struct {
		prefix, number, want string
		cut                  int
	}{
		{"paid ", "4111 1111 1111 1111", "[CARD_1]", 2},
		{"paid ", "5555-5555-5555-4444", "[CARD_1]", 5},
		{"paid ", "378282246310005", "[CARD_1]", 4},
		{"it is ", "512-44-7810", "[SSN_1]", 4},
		{"it is ", "512 44 7810", "[SSN_1]", 2},
		{"my ssn is ", "512447810", "[SSN_1]", 3},
	}
	for _, c := range cases {
		for _, code := range escapedColourCodes {
			split := c.number[:c.cut] + code + c.number[c.cut:]
			s := said{text: c.prefix + split + " ok", veiled: c.prefix + c.want + " ok", details: 1}
			v := scannedVeil(s.text)
			s.check(t, v)
			if got := v.Substitute("again " + c.number + " ok"); got != "again "+c.want+" ok" {
				t.Fatalf("from %q: plain copy sent as %q, want %s", s.text, got, c.want)
			}
		}
	}
}

func drawSSNParts(r *rand.Rand) (string, string, string) {
	area := 1 + r.IntN(898)
	if area >= 666 {
		area++
	}
	return fmt.Sprintf("%03d", area), fmt.Sprintf("%02d", 1+r.IntN(99)), fmt.Sprintf("%04d", 1+r.IntN(9999))
}

func drawSplitWith(r *rand.Rand, number string, writings []string, codes []string, count int) string {
	parts := strings.Split(number, "")
	for i, c := range number {
		parts[i] = fmt.Sprintf(writings[r.IntN(len(writings))], c)
	}
	for range count {
		parts[r.IntN(len(parts)-1)] += codes[r.IntN(len(codes))]
	}
	return strings.Join(parts, "")
}

const escapedSplitNumbers = 3000

func TestVeilSendsNoDigitOfANumberSplitByAnEscapedColourCode(t *testing.T) {
	t.Logf("intent: a card number or Social Security number is hidden whole when a terminal colour code whose ESC is written as an escape splits it, in %d seeded texts", escapedSplitNumbers)
	for seed := range uint64(escapedSplitNumbers) {
		r := rand.New(rand.NewPCG(seed, 10184))
		prefix, number, want := "paid ", "", "[CARD_1]"
		switch r.IntN(3) {
		case 0:
			number = drawCard(r)
		case 1:
			a, g, s := drawSSNParts(r)
			sep := []string{"-", " "}[r.IntN(2)]
			prefix, number, want = "it is ", a+sep+g+sep+s, "[SSN_1]"
		default:
			a, g, s := drawSSNParts(r)
			prefix, number, want = "ssn ", a+g+s, "[SSN_1]"
		}
		written := drawSplitWith(r, number, digitWritings[r.IntN(3)], escapedColourCodes, 1+r.IntN(3))
		s := said{text: prefix + written + " ok", veiled: prefix + want + " ok", details: 1}
		v := scannedVeil(s.text)
		s.check(t, v)
		if got := v.Substitute("again " + onlyDigits(number) + " ok"); got != "again "+want+" ok" {
			t.Fatalf("seed %d: from %q, bare copy sent as %q", seed, s.text, got)
		}
	}
}

func TestVeilHidesABareSSNOnlyAColourCodePartsFromAnotherNumber(t *testing.T) {
	t.Log("intent: a bare nine-digit Social Security number is hidden, and digits beside it sent, when only a colour code stands between them")
	printed := maps.Clone(writings)
	delete(printed, "in a link's query")
	printed["every byte in JSON"] = writing{spell: everyByte(`\u00`)}
	for _, w := range printed {
		for _, code := range colourCodes {
			for _, beside := range [][2]string{{"1", ""}, {"9", ""}, {"", "9"}, {"2027", "123"}} {
				s := said{details: 1}
				s.add("my ssn is "+beside[0]+code+w.before, "my ssn is "+beside[0]+code+w.before)
				s.add(w.spell("512447810"), "[SSN_1]")
				s.add(w.after+code+beside[1]+" ok", w.after+code+beside[1]+" ok")
				s.check(t, scannedVeil(s.text))
			}
		}
	}
	longer := "my ssn is " + everyByte(`\u00`)("1234567890") + " ok"
	if got := scannedVeil(longer).Substitute(longer); got != longer {
		t.Errorf("a ten-digit escaped number with no colour code is sent as %q, want it as written", got)
	}
}

var placeholderOfAnSSN = regexp.MustCompile(`\[SSN_\d+\]`)

const bareSSNsBesideNumbers = 3000

func TestVeilSendsNoDigitOfABareSSNAColourCodePartsFromAnyNumber(t *testing.T) {
	t.Logf("intent: a bare nine-digit Social Security number after Social Security context is hidden whole when a terminal colour code stands between it and digits before or after it, in %d seeded texts", bareSSNsBesideNumbers)
	allCodes := append(slices.Clone(readAsNothing), escapedColourCodes...)
	for seed := range uint64(bareSSNsBesideNumbers) {
		r := rand.New(rand.NewPCG(seed, 10185))
		beside := func() string {
			return drawWritten(r, drawDigits(r, "", 1+r.IntN(5)), digitWritings[r.IntN(2)], r.IntN(2))
		}
		a, g, s := drawSSNParts(r)
		ssnDigits := a + g + s
		internal := r.IntN(3)
		ssn := drawSplitWith(r, ssnDigits, digitWritings[r.IntN(3)], allCodes, internal)
		ctx := []string{"ssn ", "Social Security: "}[r.IntN(2)]
		before := ctx + beside() + allCodes[r.IntN(len(allCodes))]
		after := allCodes[r.IntN(len(allCodes))] + beside() + " ok"
		text := before + ssn + after
		v := scannedVeil(text)
		sent := v.Substitute(text)
		at := placeholderOfAnSSN.FindStringIndex(sent)
		if at == nil || !strings.HasPrefix(before, sent[:at[0]]) || !strings.HasSuffix(after, sent[at[1]:]) {
			t.Fatalf("seed %d: %q is sent as %q, want SSN %q hidden whole", seed, text, sent, ssn)
		}
		if got := v.Substitute("again " + ssnDigits + " ok"); got != "again "+sent[at[0]:at[1]]+" ok" {
			t.Fatalf("seed %d: bare copy of %s sent as %q", seed, ssnDigits, got)
		}
	}
}

func TestVeilHidesABareCopyOfAnSSNJoinedWithACard(t *testing.T) {
	t.Log("intent: a bare copy of a Social Security number is still hidden when a card number right before it joins with it into one detail")
	for _, text := range []string{
		"3056 930902 5904 512-44-7810 paid 512447810 ok",
		"3056-930902-5904-512-44-7810 paid 512447810 ok",
		"3056 930902 5904 512 44 7810 paid 512447810 ok",
		"30569309025904\x1b[31m512-44-7810 paid 512447810 ok",
		`3056 930902 5904 512-\u001b[1m44-7810 paid 512447810 ok`,
		`3056 930902 5904 512-44-7810 paid \u0035\u0031\u0032\u0034\u0034\u0037\u0038\u0031\u0030 ok`,
	} {
		s := said{text: text, veiled: "[SSN_1] paid [SSN_1] ok", details: 1}
		v := scannedVeil(text)
		s.check(t, v)
		if got := v.Substitute("card 30569309025904 ok"); got != "card [SSN_1] ok" {
			t.Errorf("%q: card copy sent as %q", text, got)
		}
	}
	before := said{text: "paid 512447810 before 3056 930902 5904 512-44-7810 ok", veiled: "paid [SSN_1] before [SSN_1] ok", details: 1}
	before.check(t, scannedVeil(before.text))
	two := scannedVeil("3056 930902 5904 512-44-7810", "paid 512447810 ok")
	if got := two.Substitute("paid 512447810 ok"); got != "paid [SSN_1] ok" {
		t.Errorf("second segment bare copy sent as %q", got)
	}
}

var joinableIssuers = []issuer{
	{"4", 13}, {"4", 16}, {"300", 14}, {"305", 14}, {"305", 15}, {"305", 16},
	{"36", 14}, {"36", 15}, {"36", 16}, {"6011", 16}, {"644", 16}, {"65", 16},
	{"3528", 16}, {"38", 16}, {"62", 16},
}

func luhnCheckDigit(prefix string) byte {
	sum := 0
	for i := range prefix {
		n := int(prefix[len(prefix)-1-i] - '0')
		if i%2 == 0 {
			n = n/5 + n*2%10
		}
		sum += n
	}
	return byte('0' + (10-sum%10)%10)
}

func drawCardJoiningSSN(r *rand.Rand) (cardDigits, area, group, serial string) {
	from := joinableIssuers[r.IntN(len(joinableIssuers))]
	prefix := drawDigits(r, from.opens, from.length-1)
	cardDigits = prefix + string(luhnCheckDigit(prefix))
	for {
		a2 := fmt.Sprintf("%02d", r.IntN(90))
		area = a2 + string(luhnCheckDigit(cardDigits+a2))
		if area != "000" && area != "666" {
			break
		}
	}
	return cardDigits, area, fmt.Sprintf("%02d", 1+r.IntN(99)), fmt.Sprintf("%04d", 1+r.IntN(9999))
}

const ssnsAfterCards = 3000

func TestVeilSendsNoBareCopyOfAnSSNJoinedWithACard(t *testing.T) {
	t.Logf("intent: a bare copy of a Social Security number is still hidden whenever a card number right before it joins with it into one detail, in %d seeded texts", ssnsAfterCards)
	allCodes := append(slices.Clone(readAsNothing), escapedColourCodes...)
	for seed := range uint64(ssnsAfterCards) {
		r := rand.New(rand.NewPCG(seed, 10186))
		cardDigits, area, group, serial := drawCardJoiningSSN(r)
		cardSep := []string{"", " ", "-"}[r.IntN(3)]
		card := strings.Join([]string{cardDigits[:4], cardDigits[4:8], cardDigits[8:12], cardDigits[12:]}, cardSep)
		joiner := cardSep
		if joiner == "" {
			joiner = []string{" ", allCodes[r.IntN(len(allCodes))]}[r.IntN(2)]
		}
		ssnSep := []string{"-", " "}[r.IntN(2)]
		ssn := area + ssnSep + group + ssnSep + serial
		if r.IntN(3) == 0 {
			ssn = drawSplitWith(r, ssn, digitWritings[0], allCodes, 1)
		}
		joined := card + joiner + ssn
		if merged := merge(nil, Validated(joined)); len(merged) != 1 || merged[0].Type != SSN {
			t.Fatalf("seed %d: %q merged as %+v, want one joined SSN span", seed, joined, merged)
		}
		bareDigits := area + group + serial
		bareCopy := []string{bareDigits, area + "." + group + "." + serial, drawWritten(r, bareDigits, digitWritings[1], 0)}[r.IntN(3)]
		text, want := joined+" paid "+bareCopy+" ok", "[SSN_1] paid [SSN_1] ok"
		if r.IntN(2) == 0 {
			text, want = "paid "+bareCopy+" before "+joined+" ok", "paid [SSN_1] before [SSN_1] ok"
		}
		v := scannedVeil(text)
		if got := v.Substitute(text); got != want {
			t.Fatalf("seed %d: %q is sent as %q, want %q", seed, text, got, want)
		}
		if v.Holds(want) || !v.Holds("again "+bareDigits+" ok") || !v.Holds("again "+cardDigits+" ok") {
			t.Fatalf("seed %d: Holds check failed for %q", seed, text)
		}
	}
}
