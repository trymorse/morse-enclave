package privacyveil

import (
	"cmp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

type matcher struct {
	folded, exact *automaton
	digits        *digitTrie
}

type match struct {
	start, end, entity int
	short              bool
}

type key struct {
	text   string
	how    keying
	reach  reach
	entity int
	beside neighbours
}

func (k *key) textWithNeighbours() string { return k.beside.before + k.text + k.beside.after }

func newMatcher(keys []key) *matcher {
	m := &matcher{folded: &automaton{}, exact: &automaton{}, digits: &digitTrie{}}
	for _, k := range keys {
		switch {
		case k.text == "":
		case k.how == byFold:
			m.folded.add(k)
		case k.how == byDigits || isLongNumber(k.text):
			m.digits.add(k.text, k.entity)
		default:
			m.exact.add(k)
		}
	}
	m.folded.build()
	m.exact.build()
	return m
}

// find is every match in text, longest first where two overlap, in order.
func (m *matcher) find(text string) []match {
	views := viewsOf(text)
	var found []match
	hits := make([][]hit, len(views))
	for i, r := range views {
		hits[i] = m.words(r)
		for _, h := range hits[i] {
			if h.key.reach == insideWords {
				found = append(found, h.in(r))
			}
		}
	}
	found = append(found, m.digits.search(views, found)...)
	cuts := edgesOf(found)
	for i, r := range views {
		for _, h := range hits[i] {
			if h.key.reach != insideWords && cuts.endWord(r, h) {
				found = append(found, h.in(r))
			}
		}
	}
	return choose(found)
}

func (m *matcher) words(r *view) []hit {
	folded, at := foldWithOffsets(r.text)
	found := m.folded.search(folded)
	for i, h := range found {
		found[i].start, found[i].end = at[h.start], at[h.end]
	}
	return append(found, m.exact.search([]byte(r.text))...)
}

// why: a number or a key is replaced whatever letters touch it, and its placeholder then ends the word or number beside
// it, so Jane in Jane4155550199 has to be replaced with it or the last check refuses the chat. The edges are places in
// the text itself, since one reading of it can show the number and another the name, as in %4155550199J%61ne.
type edges struct{ starts, ends map[int]bool }

func edgesOf(found []match) edges {
	e := edges{starts: map[int]bool{}, ends: map[int]bool{}}
	for _, f := range found {
		e.starts[f.start], e.ends[f.end] = true, true
	}
	return e
}

func (e edges) at(place int) bool { return e.starts[place] || e.ends[place] }

func (e edges) opensNumber(r *view, at int) bool {
	if r.opensNumber(at) {
		return true
	}
	start, _ := r.source(at, at)
	return e.at(start)
}

func (e edges) closesNumber(r *view, at int) bool {
	if r.closesNumber(at) {
		return true
	}
	_, end := r.source(at, at)
	return e.at(end)
}

func (e edges) endWord(r *view, h hit) bool {
	start, end := r.source(h.start, h.end)
	opens := h.key.endsAt(r.edgeAt(h.start), h.key.beside.before) || r.partedBefore(h.start) || e.ends[start]
	return opens && (h.key.endsAt(r.edgeAt(h.end), h.key.beside.after) || r.partedAfter(h.end) || e.starts[end])
}

func (k *key) endsAt(e edge, beside string) bool {
	return e == wordEnds || e == wordMayEnd && (k.reach != asItWasFound || beside != "")
}

func wordRune(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r)
}

// choose keeps the longest of overlapping matches, and returns them in order.
func choose(found []match) []match {
	slices.SortFunc(found, func(a, b match) int {
		return cmp.Or(cmp.Compare(b.end-b.start, a.end-a.start), cmp.Compare(a.start, b.start), cmp.Compare(a.entity, b.entity))
	})
	var kept []match
	for _, h := range found {
		i, _ := slices.BinarySearchFunc(kept, h.start, func(k match, start int) int { return cmp.Compare(k.start, start) })
		if i > 0 && kept[i-1].end > h.start || i < len(kept) && kept[i].start < h.end {
			continue
		}
		kept = slices.Insert(kept, i, h)
	}
	return kept
}

// foldWithOffsets lowers text rune by rune, and maps each byte of the result to the start of the rune it came from,
// with one more entry for the end.
func foldWithOffsets(text string) ([]byte, []int) {
	folded := make([]byte, 0, len(text))
	at := make([]int, 0, len(text)+1)
	for i, r := range text {
		before := len(folded)
		folded = utf8.AppendRune(folded, unicode.ToLower(r))
		for range len(folded) - before {
			at = append(at, i)
		}
	}
	return folded, append(at, len(text))
}

// An automaton is Aho-Corasick over bytes.
type automaton struct {
	next []map[byte]int32
	fail []int32
	out  [][]int32
	keys []key
}

type hit struct {
	start, end int
	key        *key
}

func (h hit) in(r *view) match {
	start, end := r.source(h.start, h.end)
	return match{start: start, end: end, entity: h.key.entity, short: h.key.reach == asItWasFound}
}

func (a *automaton) add(k key) {
	if len(a.next) == 0 {
		a.next, a.out = []map[byte]int32{{}}, [][]int32{nil}
	}
	s, text := int32(0), k.textWithNeighbours()
	for i := 0; i < len(text); i++ {
		t, ok := a.next[s][text[i]]
		if !ok {
			t = int32(len(a.next))
			a.next[s][text[i]] = t
			a.next, a.out = append(a.next, map[byte]int32{}), append(a.out, nil)
		}
		s = t
	}
	a.out[s] = append(a.out[s], int32(len(a.keys)))
	a.keys = append(a.keys, k)
}

func (a *automaton) build() {
	if len(a.next) == 0 {
		return
	}
	a.fail = make([]int32, len(a.next))
	queue := make([]int32, 0, len(a.next))
	for _, t := range a.next[0] {
		queue = append(queue, t)
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		for b, t := range a.next[s] {
			queue = append(queue, t)
			f := a.fail[s]
			for {
				if g, ok := a.next[f][b]; ok && g != t {
					a.fail[t] = g
					break
				}
				if f == 0 {
					break
				}
				f = a.fail[f]
			}
			a.out[t] = append(a.out[t], a.out[a.fail[t]]...)
		}
	}
}

func (a *automaton) search(text []byte) []hit {
	if len(a.next) == 0 {
		return nil
	}
	var found []hit
	s := int32(0)
	for i, b := range text {
		for {
			if t, ok := a.next[s][b]; ok {
				s = t
				break
			}
			if s == 0 {
				break
			}
			s = a.fail[s]
		}
		for _, out := range a.out[s] {
			k := &a.keys[out]
			end := i + 1 - len(k.beside.after)
			found = append(found, hit{start: end - len(k.text), end: end, key: k})
		}
	}
	return found
}

// separators may stand between the digits of a number, at most maxSeparators in a row.
const (
	separators    = " -.()/+"
	maxSeparators = 3
)

const (
	// why: a reply can write a digit right against a placeholder, and the number then comes back inside a longer one.
	// Seven digits is the shortest phone number, and chance puts a given seven at one place in ten million. Fewer cannot
	// be told from part of another number, as 5000 cannot in 50000.
	minDigitsToldFromALongerNumber = 7
	// why: a longer number is looked for at every digit, so one digit repeated for a whole chat would cost the square of
	// its length.
	maxDigitsInsideALongerNumber = longestJoined
)

func isLongNumber(text string) bool {
	return len(text) >= minDigitsToldFromALongerNumber && onlyDigits(text) == text
}

type digitTrie struct {
	next   [10]*digitTrie
	entity int
	ends   bool
}

func (t *digitTrie) add(digits string, entity int) {
	n := t
	for i := 0; i < len(digits); i++ {
		d := digits[i] - '0'
		if n.next[d] == nil {
			n.next[d] = &digitTrie{}
		}
		n = n.next[d]
	}
	if !n.ends {
		n.ends, n.entity = true, entity
	}
}

func (t *digitTrie) search(views []*view, beside []match) []match {
	found, joined := t.numbers(views, edgesOf(beside))
	// why: a placeholder ends the number beside it, so a short number written against a long one has to be replaced with
	// it or the last check refuses the chat.
	if joined {
		found, _ = t.numbers(views, edgesOf(slices.Concat(beside, found)))
	}
	return found
}

func (t *digitTrie) numbers(views []*view, cuts edges) (found []match, joined bool) {
	for _, r := range views {
		for start := range len(r.text) {
			if !isDigit(rune(r.text[start])) {
				continue
			}
			best, ok := t.longest(r, start, cuts)
			if !ok {
				continue
			}
			joined = joined || !r.opensNumber(best.start) || !r.closesNumber(best.end)
			best.start, best.end = r.source(best.start, best.end)
			found = append(found, best)
		}
	}
	return found, joined
}

func mostDigitsFrom(r *view, start int, cuts edges) int {
	if cuts.opensNumber(r, start) {
		return len(r.text) - start
	}
	return maxDigitsInsideALongerNumber
}

func (t *digitTrie) longest(r *view, start int, cuts edges) (match, bool) {
	most := mostDigitsFrom(r, start, cuts)
	n, run, digits, best := t, 0, 0, match{start: -1}
	for i := start; i < len(r.text) && digits < most; i++ {
		c := r.text[i]
		if !isDigit(rune(c)) {
			if run++; run > maxSeparators || !isSeparator(c) {
				break
			}
			continue
		}
		if n = n.next[c-'0']; n == nil {
			break
		}
		run, digits = 0, digits+1
		if n.ends && (digits >= minDigitsToldFromALongerNumber || cuts.opensNumber(r, start) && cuts.closesNumber(r, i+1)) {
			best = match{start: start, end: i + 1, entity: n.entity}
		}
	}
	if best.start < 0 {
		return best, false
	}
	return withOpeningBracket(r.text, best), true
}

func withOpeningBracket(text string, number match) match {
	if number.start > 0 && text[number.start-1] == '(' && strings.Contains(text[number.start:number.end], ")") {
		number.start--
	}
	return number
}

func isSeparator(c byte) bool {
	for i := 0; i < len(separators); i++ {
		if separators[i] == c {
			return true
		}
	}
	return false
}
