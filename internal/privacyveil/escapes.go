package privacyveil

import (
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

type view struct {
	text    string
	escapes []escape
	under   *view
}

type escape struct{ from, to, at, length int }

// why: a link inside JSON inside a log is three deep. Each depth searches the text once more, so a text made to nest
// without end must stop somewhere.
const deepestEscape = 3

func viewsOf(text string) []*view {
	all := []*view{{text: text}}
	for range deepestEscape {
		next := all[len(all)-1].read()
		if next == nil {
			break
		}
		all = append(all, next)
	}
	return all
}

func (v *view) read() *view {
	next := &view{under: v}
	var out strings.Builder
	written := 0
	for i := 0; i < len(v.text); {
		skip := strings.IndexAny(v.text[i:], "\\%[\x1b")
		if skip < 0 {
			break
		}
		i += skip
		said, n, ok := escapeAt(v.text[i:])
		if ok {
			out.WriteString(v.text[written:i])
			next.escapes = append(next.escapes, escape{from: i, to: i + n, at: out.Len(), length: len(said)})
			out.WriteString(said)
			written = i + n
		}
		i += n
	}
	if len(next.escapes) == 0 {
		return nil
	}
	out.WriteString(v.text[written:])
	next.text = out.String()
	return next
}

func plainOf(views []*view, s Span) string {
	start, end := s.Start, s.End
	for _, r := range views[1:] {
		start, end = r.over(start, true), r.over(end, false)
	}
	if start >= end {
		return ""
	}
	return views[len(views)-1].text[start:end]
}

func (v *view) over(at int, far bool) int {
	i, _ := slices.BinarySearchFunc(v.escapes, at, func(e escape, at int) int { return e.from - at })
	if i == 0 {
		return at
	}
	e := v.escapes[i-1]
	if at < e.to && !far {
		return e.at
	}
	return e.at + e.length + max(0, at-e.to)
}

func (v *view) source(start, end int) (int, int) {
	for ; v.under != nil; v = v.under {
		start, end = v.startUnder(start), v.endUnder(end)
	}
	return start, end
}

func (v *view) startUnder(at int) int {
	i := v.escapesBefore(at + 1)
	if i == 0 {
		return at
	}
	if e := v.escapes[i-1]; at >= e.at+e.length {
		return e.to + at - e.at - e.length
	}
	return v.escapes[i-1].from
}

func (v *view) endUnder(at int) int {
	i := v.escapesBefore(at)
	if i == 0 {
		return at
	}
	e := v.escapes[i-1]
	return e.to + max(0, at-e.at-e.length)
}

func (v *view) escapesBefore(at int) int {
	i, _ := slices.BinarySearchFunc(v.escapes, at, func(e escape, at int) int { return e.at - at })
	return i
}

// why: a word ends at each edge of an escape, whatever the escape says, so \u00e9Jane still hides Jane: half of a longer
// word hidden costs less than a name sent.
func (v *view) partedAt(at int, under func(*view, int) int) bool {
	for ; v.under != nil; v = v.under {
		i := v.escapesBefore(at)
		if i < len(v.escapes) && v.escapes[i].at == at || i > 0 && v.escapes[i-1].at+v.escapes[i-1].length == at {
			return true
		}
		at = under(v, at)
	}
	return false
}

func (v *view) colouredAt(at int) bool {
	for ; v.under != nil; v = v.under {
		// why: only a colour code reads as nothing, so where one stands it is the first escape at that place.
		if i := v.escapesBefore(at); i < len(v.escapes) && v.escapes[i].at == at && v.escapes[i].length == 0 {
			return true
		}
		at = v.startUnder(at)
	}
	return false
}

func (v *view) partedBefore(at int) bool { return v.partedAt(at, (*view).startUnder) }

func (v *view) partedAfter(at int) bool { return v.partedAt(at, (*view).endUnder) }

// why: a reply comes in pieces, so what stands behind a word is read from its last bytes alone. A 24-bit colour such as
// \u001b[38;2;255;255;255m, put in a link inside a link, takes 48.
const longestEscape = 64

func endsWithEscape(text string) bool {
	views := viewsOf(text)
	last := views[len(views)-1]
	return last.partedBefore(len(last.text))
}

func (v *view) opensNumber(at int) bool {
	return at == 0 || !isDigit(rune(v.text[at-1])) || v.partedBefore(at)
}

func (v *view) closesNumber(at int) bool {
	return at == len(v.text) || !isDigit(rune(v.text[at])) || v.partedAfter(at)
}

func escapeAt(text string) (said string, n int, ok bool) {
	if n := colourCode(text); n > 0 {
		return "", n, true
	}
	switch text[0] {
	case '%':
		said, n, ok = bytesAt(text)
	case '\\':
		said, n, ok = backslashAt(text)
	default:
		return "", 1, false
	}
	// why: a colour code whose ESC is written as \u001b or \x1b must disappear whole in one read, or bare [1m is
	// stripped first and leaves a lone ESC between digits.
	if ok && said == "\x1b" {
		if tail := csiTail(text[n:]); tail > 0 {
			return "", n + tail, true
		}
	}
	return said, n, ok
}

// why: ECMA-48 section 5.4 writes a control sequence as ESC [, parameters, intermediates and one final byte. A log pasted
// from a browser has lost the ESC, so there only a whole colour, digits and an m, is read as one.
func colourCode(text string) int {
	if rest, ok := strings.CutPrefix(text, "\x1b"); ok {
		if tail := csiTail(rest); tail > 0 {
			return 1 + tail
		}
		return 0
	}
	rest, ok := strings.CutPrefix(text, "[")
	if !ok || rest == "" || !isDigit(rune(rest[0])) {
		return 0
	}
	rest, ok = strings.CutPrefix(strings.TrimLeft(rest, "0123456789:;"), "m")
	if !ok {
		return 0
	}
	// why: grep writes ESC [K, erase to the end of the line, after each colour.
	return len(text) - len(strings.TrimPrefix(rest, "[K"))
}

func csiTail(text string) int {
	rest, ok := strings.CutPrefix(text, "[")
	if !ok {
		return 0
	}
	rest = strings.TrimLeft(rest, "0123456789:;<=>?")
	rest = strings.TrimLeft(rest, " !\"#$%&'()*+,-./")
	if rest == "" || rest[0] < '@' || rest[0] > '~' {
		return 0
	}
	return len(text) - len(rest) + 1
}

var controls = map[byte]string{'n': "\n", 't': "\t", 'r': "\r", 'b': "\b", 'f': "\f", 'v': "\v", 'a': "\a", 'e': "\x1b",
	'E': "\x1b", '/': "/", '"': `"`, '\'': "'"}

// why: text quoted twice doubles every backslash (RFC 8259, section 7), so a run of any length escapes one character.
func backslashAt(text string) (string, int, bool) {
	run := len(text) - len(strings.TrimLeft(text, `\`))
	rest := text[run:]
	if rest == "" {
		return `\`, run, run > 1
	}
	if said, n, ok := bytesAt(text); ok {
		return said, n, true
	}
	if r, n := codePointAt(rest); n > 0 {
		low, m := codePointAt(strings.TrimLeft(rest[n:], `\`))
		if pair := utf16.DecodeRune(r, low); m > 0 && pair != utf8.RuneError {
			return string(pair), len(text) - len(strings.TrimLeft(rest[n:], `\`)) + m, true
		}
		return string(r), run + n, true
	}
	if said, ok := controls[rest[0]]; ok {
		return said, run + 1, true
	}
	if rest[0] == '0' {
		return "\x00", run + 1, true
	}
	return `\`, run, run > 1
}

func codePointAt(text string) (rune, int) {
	digits, n := "", 0
	switch {
	case strings.HasPrefix(text, "u{"):
		if end := strings.IndexByte(text[:min(len(text), len("u{10ffff}"))], '}'); end > 0 {
			digits, n = text[2:end], end+1
		}
	case strings.HasPrefix(text, "u") && len(text) >= 5:
		digits, n = text[1:5], 5
	case strings.HasPrefix(text, "U") && len(text) >= 9:
		digits, n = text[1:9], 9
	}
	point, err := strconv.ParseUint(digits, 16, 31)
	if err != nil {
		return 0, 0
	}
	return rune(point), n
}

// why: Python writes a no-break space as \xa0 in text and as \xc2\xa0 in bytes, so bytes that are not UTF-8 are Latin-1.
func bytesAt(text string) (string, int, bool) {
	var bytes [utf8.UTFMax]byte
	var ends [utf8.UTFMax]int
	count, at := 0, 0
	for count < len(bytes) && (count == 0 || bytes[0] >= utf8.RuneSelf) {
		b, n := byteAt(text[at:])
		if n == 0 {
			break
		}
		at += n
		bytes[count], ends[count] = b, at
		count++
	}
	if count == 0 {
		return "", 1, false
	}
	r, size := utf8.DecodeRune(bytes[:count])
	if r == utf8.RuneError && size == 1 {
		return string(rune(bytes[0])), ends[0], true
	}
	return string(r), ends[size-1], true
}

func byteAt(text string) (byte, int) {
	digits, base := "", 16
	rest, percent := strings.CutPrefix(text, "%")
	switch behind := strings.TrimLeft(text, `\`); {
	case percent && len(rest) >= 2:
		digits, rest = rest[:2], rest[2:]
	case len(behind) == len(text):
		return 0, 0
	case strings.HasPrefix(behind, "x") && len(behind) >= 3:
		digits, rest = behind[1:3], behind[3:]
	case len(behind) >= 3:
		digits, rest, base = behind[:3], behind[3:], 8
	}
	b, err := strconv.ParseUint(digits, base, 8)
	if err != nil {
		return 0, 0
	}
	return byte(b), len(text) - len(rest)
}
