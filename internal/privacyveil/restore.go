package privacyveil

import (
	"encoding/json"
	"slices"
	"strings"
	"unicode/utf8"
)

// A Restorer puts a veil's values back into one field of a reply as the field arrives in fragments. It holds back a
// tail that could open a placeholder until a later fragment, or Flush, shows whether it does.
type Restorer struct {
	v    *Veil
	held string
	// why: a bare placeholder must not follow a word, judged on the vendor's text and not on the values put back.
	behind  string
	said    string
	settled bool
	// releases, when set, makes this a restorer of tool-call arguments: JSON text into which only the types it
	// releases go back, escaped, while every other placeholder stays as written and is listed as held.
	releases func(Type) bool
	json     jsonState
	kept     []string
}

func (v *Veil) Restorer() *Restorer { return &Restorer{v: v} }

// ArgumentRestorer is for a tool call's arguments, which are JSON: only the types releases admits go back, and every
// other placeholder stays, which Held lists.
func (v *Veil) ArgumentRestorer(releases func(Type) bool) *Restorer {
	if releases == nil {
		releases = func(Type) bool { return false }
	}
	return &Restorer{v: v, releases: releases}
}

// Next is the text to send for fragment, values restored, less a tail it holds back.
func (r *Restorer) Next(fragment string) string {
	space := ""
	if r.settled && fragment != "" {
		r.settled = false
		// why: [ can open a placeholder whose value touches this one.
		if fragment[0] == '[' || (&view{text: r.said + fragment}).edgeAt(len(r.said)) != wordEnds {
			space, r.said = " ", r.said+" "
		}
	}
	return space + r.scan(r.held+fragment, false)
}

// Flush is the tail held back, restored where it is a whole placeholder. A field ends with it.
func (r *Restorer) Flush() string { return r.scan(r.held, true) }

// why: the text a reply has gone on from, to a tool call or its answer, reaches the client in order. Should it go on
// after all, a space keeps its next word off the value.
func (r *Restorer) Settle() string {
	if _, n, _ := r.v.placeholderAt(r.held, true); r.releases != nil || n == 0 || n < len(r.held) {
		return ""
	}
	r.settled = true
	return r.Flush()
}

// Held lists the placeholders left in, each once, in the order they came.
func (r *Restorer) Held() []string { return r.kept }

func (r *Restorer) Holding() bool { return r.held != "" }

func (r *Restorer) scan(pending string, final bool) string {
	r.held = ""
	if r.v.Empty() {
		return pending
	}
	var out strings.Builder
	from, said := len(r.behind), r.behind+pending
	read := len(said)
	defer func() {
		r.behind = said[max(0, read-longestEscape):read]
		r.said = lastSaid(r.said, out.String())
	}()
	for i := 0; i < len(pending); {
		c := pending[i]
		if c == '[' || isUpper(c) && wordCanStartAfter(said[max(0, from+i-longestEscape):from+i]) {
			e, n, partial := r.v.placeholderAt(pending[i:], final)
			back := false
			if n > 0 {
				back, partial = r.goesBack(e, lastSaid(r.said, out.String()), pending[i+n:], final)
			}
			if partial {
				r.held, read = pending[i:], from+i
				break
			}
			if n > 0 {
				r.put(&out, e, pending[i:i+n], back)
				i += n
				continue
			}
		}
		r.emit(&out, pending[i:i+1])
		i++
	}
	return out.String()
}

func wordCanStartAfter(text string) bool {
	return text == "" || !isWord(text[len(text)-1]) || endsWithEscape(text)
}

// placeholderAt is the entity whose placeholder opens s and its length, or partial when s could still become one: a
// bracketed placeholder cut short, or a bare one whose end the next byte would show.
func (v *Veil) placeholderAt(s string, final bool) (e int, n int, partial bool) {
	for i, ent := range v.entities {
		for _, p := range []string{ent.Placeholder, ent.Bare} {
			switch {
			case strings.HasPrefix(s, p):
				if p == ent.Placeholder {
					return i, len(p), false
				}
				if len(s) == len(p) {
					if final {
						return i, len(p), false
					}
					return 0, 0, true
				}
				if !isWord(s[len(p)]) {
					return i, len(p), false
				}
			case !final && len(s) < len(p) && strings.HasPrefix(p, s):
				partial = true
			}
		}
	}
	return 0, 0, partial
}

func (r *Restorer) admits(e int) bool { return r.releases == nil || r.releases(r.v.entities[e].Type) }

func (r *Restorer) goesBack(e int, before, rest string, final bool) (back, partial bool) {
	switch {
	case !r.admits(e):
		return false, false
	case r.releases == nil:
	case !r.json.inString:
		return true, false
	case r.json.unfinished():
		return false, false
	default:
		before = string(r.json.said) + r.json.escape
	}
	after, partial := r.firstOf(rest, final)
	return !partial && r.v.hidesAgain(before, r.v.entities[e].Value, after), partial
}

func (r *Restorer) firstOf(rest string, final bool) (said string, partial bool) {
	if rest == "" {
		return "", !final
	}
	if e, n, partial := r.v.placeholderAt(rest, final); partial || n > 0 && r.admits(e) {
		if partial {
			return "", true
		}
		return r.v.entities[e].Value, false
	}
	if r.releases == nil {
		_, n := utf8.DecodeRuneInString(rest)
		return rest[:n], !final && !utf8.FullRuneInString(rest)
	}
	if rest[0] == '"' {
		return "", false
	}
	said, _, whole := firstOfJSONString(rest)
	return said, !final && !whole
}

// why: a value the next request's Veil would not hide where it stands goes out to the provider, as Marcus Whitfield does
// in "the Marcus Whitfields", so its placeholder stays as the model wrote it.
func (v *Veil) hidesAgain(before, value, after string) bool {
	found := v.match.find(before + value + after)
	return !slices.ContainsFunc(v.match.find(value), func(alone match) bool {
		start, end := len(before)+alone.start, len(before)+alone.end
		return !slices.ContainsFunc(found, func(f match) bool { return f.start <= start && end <= f.end })
	})
}

func lastSaid(before, text string) string {
	if len(text) < longestEscape {
		text = before + text
	}
	return text[max(0, len(text)-longestEscape):]
}

func (r *Restorer) put(out *strings.Builder, e int, written string, back bool) {
	ent := r.v.entities[e]
	switch {
	case !back:
		if r.releases != nil && !slices.Contains(r.kept, ent.Placeholder) {
			r.kept = append(r.kept, ent.Placeholder)
		}
		r.emit(out, written)
	case r.releases == nil:
		r.emit(out, ent.Value)
	case r.json.inString:
		quoted, _ := json.Marshal(ent.Value)
		r.emit(out, string(quoted[1:len(quoted)-1]))
	default:
		quoted, _ := json.Marshal(ent.Value)
		r.emit(out, string(quoted))
	}
}

func (r *Restorer) emit(out *strings.Builder, s string) {
	if s == "" {
		return
	}
	out.WriteString(s)
	if r.releases != nil {
		r.json.advance(s)
	}
}

// jsonState follows JSON text far enough to know whether the next byte is inside a string.
type jsonState struct {
	inString bool
	said     []byte
	escape   string
}

func (j *jsonState) advance(s string) {
	for i := range len(s) {
		c := s[i]
		switch {
		case j.escape != "" || j.inString && c == '\\':
			j.advanceEscape(s[i : i+1])
		case c == '"':
			j.inString, j.said = !j.inString, j.said[:0]
		case j.inString:
			j.say(s[i : i+1])
		}
	}
}

func (j *jsonState) advanceEscape(next string) {
	j.escape += next
	said, n, whole := firstOfJSONString(j.escape)
	if !whole {
		return
	}
	rest := j.escape[n:]
	j.say(said)
	j.escape = ""
	j.advance(rest)
}

func (j *jsonState) say(s string) {
	if j.said = append(j.said, s...); len(j.said) > 2*longestEscape {
		j.said = append(j.said[:0], j.said[len(j.said)-longestEscape:]...)
	}
}

// why: a value put right behind an escape a model left unfinished, such as \ or \u00, would lose its first characters to it.
func (j *jsonState) unfinished() bool { return len(j.escape)%jsonCodeUnit != 0 }

const jsonCodeUnit = len(`\u0000`)

func firstOfJSONString(s string) (said string, n int, whole bool) {
	switch {
	case s[0] != '\\':
		_, n = utf8.DecodeRuneInString(s)
		return s[:n], n, utf8.FullRuneInString(s)
	case !strings.HasPrefix(s, `\u`):
		n = 2
	case len(s) >= jsonCodeUnit && opensPair(s):
		n = 2 * jsonCodeUnit
	default:
		n = jsonCodeUnit
	}
	if len(s) < n {
		return s, len(s), false
	}
	if json.Unmarshal([]byte(`"`+s[:n]+`"`), &said) != nil {
		said = s[:n]
	}
	return said, n, true
}

// why: JSON writes a character past U+FFFF as two escapes (RFC 8259, section 7), so the first half waits for the second.
func opensPair(s string) bool {
	unit, _ := codePointAt(s[1:])
	rest := s[jsonCodeUnit:min(len(s), jsonCodeUnit+2)]
	return 0xd800 <= unit && unit < 0xdc00 && strings.HasPrefix(`\u`, rest)
}
