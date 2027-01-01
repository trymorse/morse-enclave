package privacyveil

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
)

// Segment is client text a veil was found in. Literal marks user and system text, whose own placeholders a
// numbering skips.
type Segment struct {
	Text    string
	Literal bool
}

// A Veil maps the details found in one request to placeholders, and back.
type Veil struct {
	entities []entity
	byText   map[string]int
	match    *matcher
}

type entity struct {
	Type             Type
	Placeholder      string
	Bare             string
	Value            string
	Plain            string
	NumbersInside    []string
	BesideWhereFound map[neighbours]bool
}

func (e *entity) keepBeside(n neighbours) {
	if n == (neighbours{}) {
		return
	}
	if e.BesideWhereFound == nil {
		e.BesideWhereFound = map[neighbours]bool{}
	}
	e.BesideWhereFound[n] = true
}

func (e entity) spellings() []string {
	if e.Plain == "" {
		return []string{e.Value}
	}
	return []string{e.Value, e.Plain}
}

// Entity is one detail and its placeholder, as a report lists it.
type Entity struct {
	Placeholder string `json:"placeholder"`
	Type        Type   `json:"type"`
	Value       string `json:"value"`
}

// minPart is the fewest letters a part of a name needs to stand for the name on its own.
const minPart = 3

// stopParts are words too common to stand for a name: a name's part that is one of them is matched only within the
// whole name.
var stopParts = map[string]bool{
	"and": true, "the": true, "for": true, "but": true, "not": true, "von": true, "van": true, "der": true, "den": true,
	"del": true, "della": true, "los": true, "las": true, "mrs": true, "miss": true,
	"january": true, "february": true, "march": true, "april": true, "may": true, "june": true, "july": true,
	"august": true, "september": true, "october": true, "november": true, "december": true, "monday": true,
	"tuesday": true, "wednesday": true, "thursday": true, "friday": true, "saturday": true, "sunday": true,
}

// New maps the details found in segments, spans[i] holding segment i's, to placeholders. Each type's placeholders
// are numbered from 1 in the order the details first appear, skipping any number a user or system segment already
// writes. A name's whole-word parts stand for it, except a part that two names share, which gets its own.
func New(segments []Segment, spans [][]Span) *Veil {
	found := detected(segments, spans)
	taken := map[Type]map[int]bool{}
	for _, seg := range segments {
		if seg.Literal {
			literals(seg.Text, taken)
		}
	}
	v := &Veil{byText: map[string]int{}}
	var keys []key
	index := make([]int, len(found))
	parts, shared := nameParts(found)
	sharedIndex := map[string]int{}
	for i, e := range found {
		if owner, ok := wholePart(e, parts); ok && owner != i {
			index[i] = -1
			continue
		}
		index[i] = len(v.entities)
		v.entities = append(v.entities, e)
		if w, ok := sharedPart(e, shared); ok {
			sharedIndex[w] = index[i]
		}
	}
	for _, w := range shared {
		if _, ok := sharedIndex[w]; !ok {
			sharedIndex[w] = len(v.entities)
			v.entities = append(v.entities, entity{Type: Name, Value: w})
		}
	}
	for i, e := range found {
		target := index[i]
		if target < 0 {
			owner, _ := wholePart(e, parts)
			target = index[owner]
		}
		for _, s := range e.spellings() {
			reach := e.Type.reach(s)
			keys = append(keys, key{text: e.Type.key(s), how: e.Type.keying(), reach: reach, entity: target})
			// why: a link's query writes a space as + (WHATWG URL, application/x-www-form-urlencoded).
			if e.Type.keying() != byDigits && strings.Contains(s, " ") {
				keys = append(keys, key{text: e.Type.key(strings.ReplaceAll(s, " ", "+")), how: e.Type.keying(), reach: reach, entity: target})
			}
		}
		for n := range e.BesideWhereFound {
			keys = append(keys, key{text: e.Type.key(e.Value), how: e.Type.keying(), reach: e.Type.reach(e.Value), entity: target, beside: n})
		}
	}
	for _, w := range slices.Sorted(maps.Keys(parts)) {
		keys = append(keys, key{text: w, how: byBytes, reach: Name.reach(w), entity: index[parts[w]]})
	}
	for _, w := range shared {
		keys = append(keys, key{text: w, how: byBytes, reach: Name.reach(w), entity: sharedIndex[w]})
	}
	// why: the first key of a number keeps it, so these come last and a number found by itself keeps its own placeholder.
	for i, e := range found {
		for _, number := range e.NumbersInside {
			keys = append(keys, key{text: number, how: byDigits, entity: index[i]})
		}
	}
	next := map[Type]int{}
	for i := range v.entities {
		e := &v.entities[i]
		n := next[e.Type] + 1
		for taken[e.Type][n] {
			n++
		}
		next[e.Type] = n
		e.Placeholder, e.Bare = placeholder(e.Type, n), bare(e.Type, n)
		v.byText[e.Placeholder], v.byText[e.Bare] = i, i
	}
	v.match = newMatcher(keys)
	return v
}

// detected is each distinct detail in the spans, in the order it first appears, keyed as its type keys it.
func detected(segments []Segment, spans [][]Span) []entity {
	var found []entity
	seen := map[string]int{}
	for i, seg := range segments {
		if i >= len(spans) {
			break
		}
		list := slices.Clone(spans[i])
		slices.SortStableFunc(list, func(a, b Span) int { return a.Start - b.Start })
		views := viewsOf(seg.Text)
		var numbers []printedNumber
		if slices.ContainsFunc(list, func(s Span) bool { return s.Type.keying() == byDigits }) {
			numbers = numbersPrinted(views)
		}
		for _, s := range list {
			if !validSpan(seg.Text, s) {
				continue
			}
			surface := strings.TrimSpace(seg.Text[s.Start:s.End])
			if s.Type.key(surface) == "" {
				continue
			}
			id := s.Type.identity(surface)
			at, again := seen[id]
			if !again {
				at = len(found)
				seen[id] = at
				found = append(found, entity{Type: s.Type, Value: surface, Plain: strings.TrimSpace(plainOf(views, s))})
			}
			if s.Type.keying() == byDigits {
				found[at].NumbersInside = withNumbersInside(found[at].NumbersInside, s, numbers)
				continue
			}
			if short(surface) {
				found[at].keepBeside(neighboursWhereWordMayEnd(seg.Text, s, surface))
			}
		}
	}
	return withoutPlainOfAnother(found, seen)
}

func withoutPlainOfAnother(found []entity, seen map[string]int) []entity {
	for i := range found {
		e := &found[i]
		if e.Plain == "" {
			continue
		}
		id := e.Type.identity(e.Plain)
		if _, ok := seen[id]; ok || e.Type.key(e.Plain) == "" {
			e.Plain = ""
			continue
		}
		seen[id] = i
	}
	return found
}

func withNumbersInside(have []string, s Span, numbers []printedNumber) []string {
	from, _ := slices.BinarySearchFunc(numbers, s.Start, func(n printedNumber, start int) int { return n.start - start })
	for _, n := range numbers[from:] {
		if n.start >= s.End {
			break
		}
		if n.end <= s.End && !slices.Contains(have, n.digits) {
			have = append(have, n.digits)
		}
	}
	return have
}

// nameParts finds the whole-word parts of each name of more than one word: those that one name alone has, mapped to
// its index, and those that two or more share, in order.
func nameParts(found []entity) (map[string]int, []string) {
	owners := map[string][]int{}
	var order []string
	for i, e := range found {
		var words []string
		for _, s := range e.spellings() {
			words = append(words, nameWords(e.Type, s)...)
		}
		if len(words) < 2 {
			continue
		}
		for _, w := range words {
			if letterCount(w) < minPart || stopParts[fold(w)] || slices.Contains(owners[w], i) {
				continue
			}
			if owners[w] == nil {
				order = append(order, w)
			}
			owners[w] = append(owners[w], i)
		}
	}
	parts := map[string]int{}
	var shared []string
	for _, w := range order {
		if len(owners[w]) == 1 {
			parts[w] = owners[w][0]
		} else {
			shared = append(shared, w)
		}
	}
	return parts, shared
}

func nameWords(t Type, spelled string) []string {
	if t != Name {
		return nil
	}
	var words []string
	for _, w := range strings.FieldsFunc(spelled, func(r rune) bool { return unicode.IsSpace(r) || r == ',' }) {
		if w = strings.TrimFunc(w, func(r rune) bool { return !unicode.IsLetter(r) && r != '-' && r != '\'' }); w != "" {
			words = append(words, w)
		}
	}
	return words
}

// wholePart is the longer name a one-word name is a part of, when exactly one name has that part.
func wholePart(e entity, parts map[string]int) (int, bool) {
	if words := nameWords(e.Type, e.Value); len(words) != 1 {
		return 0, false
	}
	for _, w := range slices.Sorted(maps.Keys(parts)) {
		if fold(w) == fold(e.Value) {
			return parts[w], true
		}
	}
	return 0, false
}

// sharedPart is the part two names share that a one-word name is.
func sharedPart(e entity, shared []string) (string, bool) {
	if words := nameWords(e.Type, e.Value); len(words) != 1 {
		return "", false
	}
	for _, w := range shared {
		if fold(w) == fold(e.Value) {
			return w, true
		}
	}
	return "", false
}

func letterCount(s string) int {
	n := 0
	for _, r := range s {
		if unicode.IsLetter(r) {
			n++
		}
	}
	return n
}

// Empty is a veil that found nothing, which changes no text.
func (v *Veil) Empty() bool { return len(v.entities) == 0 }

// Substitute writes text with every value it holds replaced by its placeholder.
func (v *Veil) Substitute(text string) string {
	if v.Empty() || text == "" {
		return text
	}
	found := v.match.find(text)
	if len(found) == 0 {
		return text
	}
	var out strings.Builder
	at := 0
	for _, h := range found {
		// A number matches from its first digit, so the + of an international phone stays outside the match. When the
		// detail was written with it, the placeholder takes it too, or a reply that restores the value would double it.
		if h.start > at && text[h.start-1] == '+' && strings.HasPrefix(v.entities[h.entity].Value, "+") {
			h.start--
		}
		out.WriteString(text[at:h.start])
		out.WriteString(v.entities[h.entity].Placeholder)
		at = h.end
	}
	out.WriteString(text[at:])
	return out.String()
}

// Holds reports whether text still holds a value outside the placeholders, which a veiled request must never do.
func (v *Veil) Holds(text string) bool {
	if v.Empty() || text == "" {
		return false
	}
	for _, h := range v.match.find(text) {
		if v.insidePlaceholder(text, h) {
			continue
		}
		// why: a short detail left in doubt against a longer one ends its word once that is a placeholder, so only here does
		// it look like one the rewrite missed.
		if h.short && v.besidePlaceholder(text, h) {
			continue
		}
		return true
	}
	return false
}

func (v *Veil) besidePlaceholder(text string, h match) bool {
	return slices.ContainsFunc(v.entities, func(e entity) bool {
		return strings.HasSuffix(text[:h.start], e.Placeholder) || strings.HasPrefix(text[h.end:], e.Placeholder)
	})
}

func (v *Veil) insidePlaceholder(text string, h match) bool {
	for _, e := range v.entities {
		for from := max(0, h.end-len(e.Placeholder)); from <= h.start; from++ {
			if strings.HasPrefix(text[from:], e.Placeholder) {
				return true
			}
		}
	}
	return false
}

// Entities lists every detail and its placeholder, in placeholder order of first appearance.
func (v *Veil) Entities() []Entity {
	list := make([]Entity, len(v.entities))
	for i, e := range v.entities {
		list[i] = Entity{Placeholder: e.Placeholder, Type: e.Type, Value: e.Value}
	}
	return list
}

func (v *Veil) String() string   { return fmt.Sprintf("privacyveil.Veil(%d details)", len(v.entities)) }
func (v *Veil) GoString() string { return v.String() }
