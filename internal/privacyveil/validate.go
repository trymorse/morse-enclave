package privacyveil

import (
	"regexp"
	"slices"
	"strings"
)

var (
	digitRun    = regexp.MustCompile(`\d+(?:[ -]\d+)*`)
	digitGroup  = regexp.MustCompile(`\d+`)
	ssnContext  = []string{"ssn", "social security"}
	contextBack = 40
)

const (
	ssnLength = 11
	ssnDigits = 9
)

// Validated finds the Social Security and payment card numbers in text that pass their checks, which the filter may
// miss or label only as an account number.
func Validated(text string) []Span {
	var spans []Span
	found := map[Span]bool{}
	for _, r := range viewsOf(text) {
		for _, s := range validatedIn(r) {
			s.Start, s.End = r.source(s.Start, s.End)
			if !found[s] {
				found[s] = true
				spans = append(spans, s)
			}
		}
	}
	return spans
}

func validatedIn(r *view) []Span {
	return append(r.ssns(), joinCards(r.text, r.cardNumbers())...)
}

func (v *view) ssns() []Span {
	return append(v.dashedSSNs(), v.bareSSNs()...)
}

func (v *view) dashedSSNs() []Span {
	var spans []Span
	for i := 0; i+ssnLength <= len(v.text); i++ {
		s := v.text[i : i+ssnLength]
		if ssnShapeAt(s) && v.boundedByColour(i, i+ssnLength) && validSSN(onlyDigits(s)) {
			spans = append(spans, Span{Start: i, End: i + ssnLength, Type: SSN})
		}
	}
	return spans
}

func ssnShapeAt(s string) bool {
	if (s[3] != '-' && s[3] != ' ') || s[6] != s[3] {
		return false
	}
	for i := range ssnLength {
		if i != 3 && i != 6 && !isDigit(rune(s[i])) {
			return false
		}
	}
	return true
}

func (v *view) bareSSNs() []Span {
	var spans []Span
	for _, at := range digitGroup.FindAllStringIndex(v.text, -1) {
		if at[1]-at[0] < ssnDigits {
			continue
		}
		spans = append(spans, v.bareSSNsIn(at[0], at[1])...)
	}
	return spans
}

func (v *view) bareSSNsIn(from, to int) []Span {
	var spans []Span
	cuts := v.colourCuts(from, to)
	for i, j := 0, 1; j < len(cuts); {
		switch diff := cuts[j] - cuts[i]; {
		case diff < ssnDigits:
			j++
		case diff > ssnDigits:
			i++
		default:
			start, end := cuts[i], cuts[j]
			if validSSN(v.text[start:end]) && namesSSN(v.text[max(0, start-contextBack):start]) {
				spans = append(spans, Span{Start: start, End: end, Type: SSN})
			}
			i++
			j++
		}
	}
	return spans
}

func (v *view) colourCuts(start, end int) []int {
	cuts := []int{start}
	for at := start + 1; at < end; at++ {
		if v.colouredAt(at) {
			cuts = append(cuts, at)
		}
	}
	return append(cuts, end)
}

const (
	longestCard = 19
	// why: cards are printed in groups of four or more digits but for the last, so only such groups are read as a card
	// inside a longer run; a list of small numbers would otherwise be taken for cards.
	printedGroup = 4
	// why: every digit group is searched against each found number whole, so a long run of cards joined into one number
	// would cost the square of its length.
	longestJoined = 4 * longestCard
)

func (v *view) cardNumbers() []Span {
	var cards []Span
	for _, at := range digitRun.FindAllStringIndex(v.text, -1) {
		pieces := v.piecesOf(at[0], at[1])
		for first := range pieces {
			cards = append(cards, cardsFrom(v.text, pieces[first:])...)
		}
	}
	return cards
}

// why: a colour code can stand inside a card or between a card and another number, so each group of digits is cut into
// pieces at its colour codes: a card may start and end at a cut but need not.
type piece struct {
	start, end int
	opensRun   bool
	endsShort  bool
}

func (v *view) piecesOf(start, end int) []piece {
	var pieces []piece
	for _, group := range digitGroup.FindAllStringIndex(v.text[start:end], -1) {
		from, to := start+group[0], start+group[1]
		p := piece{start: from, opensRun: from == start}
		for at := from + 1; at < to; at++ {
			if v.colouredAt(at) {
				p.end = at
				pieces = append(pieces, p)
				p = piece{start: at, opensRun: true}
			}
		}
		p.end, p.endsShort = to, to-from < printedGroup
		pieces = append(pieces, p)
	}
	return pieces
}

type printedNumber struct {
	start, end int
	digits     string
}

func numbersPrinted(views []*view) []printedNumber {
	var numbers []printedNumber
	for _, r := range views {
		for _, s := range r.ssns() {
			start, end := r.source(s.Start, s.End)
			numbers = append(numbers, printedNumber{start: start, end: end, digits: onlyDigits(r.text[s.Start:s.End])})
		}
		for _, c := range r.cardNumbers() {
			start, end := r.source(c.Start, c.End)
			numbers = append(numbers, printedNumber{start: start, end: end, digits: onlyDigits(r.text[c.Start:c.End])})
		}
	}
	slices.SortStableFunc(numbers, func(a, b printedNumber) int { return a.start - b.start })
	return numbers
}

func cardsFrom(text string, pieces []piece) []Span {
	var cards []Span
	first := pieces[0]
	for _, p := range pieces {
		s := text[first.start:p.end]
		digits := onlyDigits(s)
		if len(digits) > longestCard || !consistentGroups(s) {
			break
		}
		if validCard(digits) {
			cards = append(cards, Span{Start: first.start, End: p.end, Type: Card})
		}
		if !first.opensRun && p.endsShort {
			break
		}
	}
	return cards
}

func joinCards(text string, cards []Span) []Span {
	var joined []Span
	for _, card := range cards {
		if len(joined) == 0 || card.Start >= joined[len(joined)-1].End {
			joined = append(joined, card)
			continue
		}
		last := &joined[len(joined)-1]
		end := max(last.End, card.End)
		if end-last.Start <= longestJoined {
			last.End = end
			continue
		}
		cutHere := strings.TrimRight(text[last.Start:card.Start], " -")
		last.End = last.Start + len(cutHere)
		joined = append(joined, Span{Start: card.Start, End: end, Type: Card})
	}
	return joined
}

// why: only a colour code reads as nothing and parts two digits; a digit escape is still part of the same number.
func (v *view) boundedByColour(start, end int) bool {
	opens := start == 0 || !isDigit(rune(v.text[start-1])) || v.colouredAt(start)
	closes := end == len(v.text) || !isDigit(rune(v.text[end])) || v.colouredAt(end)
	return opens && closes
}

func namesSSN(before string) bool {
	before = strings.ToLower(before)
	for _, name := range ssnContext {
		if strings.Contains(before, name) {
			return true
		}
	}
	return false
}

// validSSN follows the SSA's rules: no area 000, 666, or 900 to 999, no group 00, and no serial 0000.
func validSSN(d string) bool {
	if len(d) != 9 {
		return false
	}
	area, group, serial := d[:3], d[3:5], d[5:]
	return area != "000" && area != "666" && area[0] != '9' && group != "00" && serial != "0000"
}

// consistentGroups is a card number written with one kind of separator, or none.
func consistentGroups(s string) bool { return !(strings.Contains(s, " ") && strings.Contains(s, "-")) }

func validCard(d string) bool {
	return luhn(d) && knownIIN(d)
}

func luhn(d string) bool {
	sum, double := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if double {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		double = !double
	}
	return sum%10 == 0
}

type iinRange struct {
	low, high string
	lengths   []int
}

var iins = []iinRange{
	{"4", "4", []int{13, 16, 19}},
	{"51", "55", []int{16}},
	{"2221", "2720", []int{16}},
	{"34", "34", []int{15}},
	{"37", "37", []int{15}},
	{"6011", "6011", []int{16, 17, 18, 19}},
	{"644", "649", []int{16, 17, 18, 19}},
	{"65", "65", []int{16, 17, 18, 19}},
	{"3528", "3589", []int{16, 17, 18, 19}},
	{"300", "305", []int{14, 15, 16, 17, 18, 19}},
	{"36", "36", []int{14, 15, 16, 17, 18, 19}},
	{"38", "39", []int{16, 17, 18, 19}},
	{"62", "62", []int{16, 17, 18, 19}},
}

func knownIIN(d string) bool {
	for _, r := range iins {
		if len(d) < len(r.low) {
			continue
		}
		prefix := d[:len(r.low)]
		if prefix >= r.low && prefix <= r.high && containsInt(r.lengths, len(d)) {
			return true
		}
	}
	return false
}

func containsInt(list []int, n int) bool {
	for _, v := range list {
		if v == n {
			return true
		}
	}
	return false
}
