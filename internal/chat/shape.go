package chat

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash"
	"math/bits"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"morse/backend/internal/strictjson"
)

const (
	MaxMessages     = 4096
	MaxJSONValues   = 1 << 18
	maxNestingDepth = 10000
	openingTextCap  = 64 << 10
)

var (
	ErrTooManyMessages = errors.New("chat: messages holds more entries than MaxMessages")
	ErrTooManyValues   = errors.New("chat: the body holds more JSON values than MaxJSONValues")
	errInvalidJSON     = errors.New("chat: invalid JSON")
)

type messageSummary struct {
	valid             bool
	count             int
	promptTextBytes   int
	attachments       int
	attachmentBytes   int
	hasImage          bool
	hasVideo          bool
	allCounted        bool
	allPlainText      bool
	couldLookSealed   bool
	hasSystem         bool
	firstSystemText   string
	lastUserTextBytes int
	openingDigest     [32]byte
	hasOpeningDigest  bool
}

type keySpan struct {
	start, end int
}

type jsonScanner struct {
	raw         []byte
	pos         int
	values      int
	depth       int
	hasNonASCII bool
	schemaKey   string
	exactKeys   bool
	keys        []keySpan
	summary     messageSummary

	openingHash    hash.Hash
	openingHasText bool
	openingDone    bool
	openingBuf     []byte
	// why: the media of the part scanPartObject last read, which it resets on entry; it holds a read other than
	// mediaNone exactly when that call returned hasMedia.
	media partMedia
}

func scanRequest(raw []byte) (map[string]json.RawMessage, messageSummary, bool, error) {
	s := jsonScanner{
		raw: raw,
		summary: messageSummary{
			valid:           false,
			allCounted:      true,
			allPlainText:    true,
			couldLookSealed: true,
		},
	}
	s.skipWS()
	if s.pos >= len(raw) {
		return nil, messageSummary{}, false, errInvalidJSON
	}
	if raw[s.pos] == 'n' {
		if err := s.scanLiteral("null"); err != nil {
			return nil, messageSummary{}, false, err
		}
		s.skipWS()
		if s.pos != len(raw) {
			return nil, messageSummary{}, false, errInvalidJSON
		}
		return nil, messageSummary{}, s.hasNonASCII, nil
	}
	if raw[s.pos] != '{' {
		if err := s.scanValue(); err != nil {
			return nil, messageSummary{}, false, err
		}
		return nil, messageSummary{}, false, errInvalidJSON
	}
	fields, err := s.scanRootObject()
	if err != nil {
		return nil, messageSummary{}, false, err
	}
	s.skipWS()
	if s.pos != len(raw) {
		return nil, messageSummary{}, false, errInvalidJSON
	}
	if s.summary.count == 0 {
		s.summary.couldLookSealed = false
	}
	return fields, s.summary, s.hasNonASCII, nil
}

func (s *jsonScanner) skipWS() {
	b := s.raw
	i := s.pos
	for i < len(b) {
		c := b[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			i++
			continue
		}
		break
	}
	s.pos = i
}

func (s *jsonScanner) countValue() error {
	s.values++
	if s.values > MaxJSONValues {
		return ErrTooManyValues
	}
	return nil
}

func (s *jsonScanner) scanRootObject() (map[string]json.RawMessage, error) {
	if err := s.countValue(); err != nil {
		return nil, err
	}
	s.pos++
	s.depth++
	defer func() { s.depth-- }()

	fields := make(map[string]json.RawMessage, 12)
	keyBase := len(s.keys)
	defer func() { s.keys = s.keys[:keyBase] }()
	var keySet map[string]struct{}
	complexKeys := false

	s.skipWS()
	if s.pos >= len(s.raw) {
		return nil, errInvalidJSON
	}
	if s.raw[s.pos] == '}' {
		s.pos++
		return fields, nil
	}
	for {
		if s.pos >= len(s.raw) || s.raw[s.pos] != '"' {
			return nil, errInvalidJSON
		}
		kStart, kEnd, hasEsc, nonASCII, err := s.scanStringBounds()
		if err != nil {
			return nil, err
		}
		keyStr, err := s.recordObjectKey(keyBase, &keySet, &complexKeys, kStart, kEnd, hasEsc, nonASCII, true)
		if err != nil {
			return nil, err
		}
		s.skipWS()
		if s.pos >= len(s.raw) || s.raw[s.pos] != ':' {
			return nil, errInvalidJSON
		}
		s.pos++
		s.skipWS()
		vStart := s.pos
		if keyStr == "messages" && s.pos < len(s.raw) && s.raw[s.pos] == '[' {
			if err := s.scanMessagesArray(); err != nil {
				return nil, err
			}
		} else {
			switch keyStr {
			case "tools":
				s.schemaKey = "parameters"
			case "response_format":
				s.schemaKey = "schema"
			}
			err := s.scanValue()
			s.schemaKey = ""
			if err != nil {
				return nil, err
			}
		}
		fields[keyStr] = s.raw[vStart:s.pos]
		s.skipWS()
		if s.pos >= len(s.raw) {
			return nil, errInvalidJSON
		}
		switch s.raw[s.pos] {
		case ',':
			s.pos++
			s.skipWS()
		case '}':
			s.pos++
			return fields, nil
		default:
			return nil, errInvalidJSON
		}
	}
}

func (s *jsonScanner) scanValue() error {
	if s.pos >= len(s.raw) {
		return errInvalidJSON
	}
	switch s.raw[s.pos] {
	case '"':
		if err := s.countValue(); err != nil {
			return err
		}
		_, _, _, _, err := s.scanStringBounds()
		return err
	case '{':
		return s.scanObject()
	case '[':
		return s.scanArray()
	case 't':
		if err := s.countValue(); err != nil {
			return err
		}
		return s.scanLiteral("true")
	case 'f':
		if err := s.countValue(); err != nil {
			return err
		}
		return s.scanLiteral("false")
	case 'n':
		if err := s.countValue(); err != nil {
			return err
		}
		return s.scanLiteral("null")
	default:
		if err := s.countValue(); err != nil {
			return err
		}
		return s.scanNumber()
	}
}

func (s *jsonScanner) scanObject() error {
	if err := s.countValue(); err != nil {
		return err
	}
	if s.depth >= maxNestingDepth {
		return errInvalidJSON
	}
	s.pos++
	s.depth++
	defer func() { s.depth-- }()

	keyBase := len(s.keys)
	defer func() { s.keys = s.keys[:keyBase] }()
	var keySet map[string]struct{}
	complexKeys := false

	s.skipWS()
	if s.pos >= len(s.raw) {
		return errInvalidJSON
	}
	if s.raw[s.pos] == '}' {
		s.pos++
		return nil
	}
	for {
		if s.pos >= len(s.raw) || s.raw[s.pos] != '"' {
			return errInvalidJSON
		}
		kStart, kEnd, hasEsc, nonASCII, err := s.scanStringBounds()
		if err != nil {
			return err
		}
		keyStr, err := s.recordObjectKey(keyBase, &keySet, &complexKeys, kStart, kEnd, hasEsc, nonASCII, s.schemaKey != "" && !s.exactKeys)
		if err != nil {
			return err
		}
		s.skipWS()
		if s.pos >= len(s.raw) || s.raw[s.pos] != ':' {
			return errInvalidJSON
		}
		s.pos++
		s.skipWS()
		prevExact := s.exactKeys
		if s.schemaKey != "" && keyStr == s.schemaKey {
			s.exactKeys = true
		}
		err = s.scanValue()
		s.exactKeys = prevExact
		if err != nil {
			return err
		}
		s.skipWS()
		if s.pos >= len(s.raw) {
			return errInvalidJSON
		}
		switch s.raw[s.pos] {
		case ',':
			s.pos++
			s.skipWS()
		case '}':
			s.pos++
			return nil
		default:
			return errInvalidJSON
		}
	}
}

func (s *jsonScanner) scanArray() error {
	if err := s.countValue(); err != nil {
		return err
	}
	if s.depth >= maxNestingDepth {
		return errInvalidJSON
	}
	s.pos++
	s.depth++
	defer func() { s.depth-- }()

	s.skipWS()
	if s.pos >= len(s.raw) {
		return errInvalidJSON
	}
	if s.raw[s.pos] == ']' {
		s.pos++
		return nil
	}
	for {
		if err := s.scanValue(); err != nil {
			return err
		}
		s.skipWS()
		if s.pos >= len(s.raw) {
			return errInvalidJSON
		}
		switch s.raw[s.pos] {
		case ',':
			s.pos++
			s.skipWS()
		case ']':
			s.pos++
			return nil
		default:
			return errInvalidJSON
		}
	}
}

func (s *jsonScanner) recordObjectKey(keyBase int, keySet *map[string]struct{}, complexKeys *bool, kStart, kEnd int, hasEsc, nonASCII, needKey bool) (string, error) {
	inner := s.raw[kStart+1 : kEnd-1]
	if !hasEsc && !nonASCII && !*complexKeys {
		existing := s.keys[keyBase:]
		if *keySet == nil && len(existing) < 16 {
			for _, prev := range existing {
				if s.sameKey(s.raw[prev.start:prev.end], inner) {
					return "", strictjson.ErrDuplicateKey
				}
			}
			s.keys = append(s.keys, keySpan{start: kStart + 1, end: kEnd - 1})
			if needKey {
				return string(inner), nil
			}
			return "", nil
		}
	}

	if *keySet == nil {
		*keySet = make(map[string]struct{}, len(s.keys)-keyBase+8)
		for _, prev := range s.keys[keyBase:] {
			(*keySet)[s.normalizeKey(string(s.raw[prev.start:prev.end]))] = struct{}{}
		}
		s.keys = s.keys[:keyBase]
	}
	if hasEsc || nonASCII {
		*complexKeys = true
	}
	var key string
	if hasEsc {
		if err := json.Unmarshal(s.raw[kStart:kEnd], &key); err != nil {
			return "", errInvalidJSON
		}
	} else {
		key = string(inner)
	}
	norm := s.normalizeKey(key)
	if _, seen := (*keySet)[norm]; seen {
		return "", strictjson.ErrDuplicateKey
	}
	(*keySet)[norm] = struct{}{}
	return key, nil
}

func (s *jsonScanner) sameKey(a, b []byte) bool {
	if s.exactKeys {
		return bytes.Equal(a, b)
	}
	return asciiEqualFold(a, b)
}

func (s *jsonScanner) normalizeKey(key string) string {
	if s.exactKeys {
		return key
	}
	return foldASCIIOrUnicode(key)
}

func (s *jsonScanner) scanStringBounds() (start, end int, hasEsc, nonASCII bool, err error) {
	t, err := s.scanText()
	return t.start, t.end, t.escaped, t.nonASCII, err
}

type stringToken struct {
	start, end, decoded int
	escaped, nonASCII   bool
}

// why: production bodies are mostly long ASCII strings, so 8 bytes at a time are read as one word, and the scan jumps to
// the first byte in it that can end, escape or break the string or leave ASCII. Each test below is the zero-byte trick,
// which can mark bytes above a marked one wrongly but never the lowest, so the lowest mark is that first byte.
const (
	lowBits  = 0x0101010101010101
	highBits = 0x8080808080808080
)

func stringDelimiters(v uint64) uint64 {
	quote := v ^ (lowBits * '"')
	backslash := v ^ (lowBits * '\\')
	special := (quote - lowBits) &^ quote
	special |= (backslash - lowBits) &^ backslash
	return special | (v-lowBits*0x20)&^v
}

// why: encoding/json decodes each invalid UTF-8 byte and each unpaired surrogate escape as U+FFFD, three bytes, and
// the decoded length must equal what the full read of the messages counts.
func (s *jsonScanner) scanText() (stringToken, error) {
	b := s.raw
	t := stringToken{start: s.pos}
	i := s.pos + 1
	n := len(b)
	for i < n {
		plain := plainRun(b, i)
		i += plain
		t.decoded += plain
		if plain == 8 {
			continue
		}
		c := b[i]
		switch {
		case c == '"':
			s.pos = i + 1
			t.end = i + 1
			return t, nil
		case c == '\\':
			t.escaped = true
			next, size, ok := escapeAt(b, i)
			if !ok {
				return stringToken{}, errInvalidJSON
			}
			i = next
			t.decoded += size
		case c < 0x20:
			return stringToken{}, errInvalidJSON
		case c < 0x80:
			i++
			t.decoded++
		default:
			t.nonASCII = true
			s.hasNonASCII = true
			end := textRunEnd(b, i)
			t.decoded += decodedRunBytes(b[i:end])
			i = end
		}
	}
	return stringToken{}, errInvalidJSON
}

func textRunEnd(b []byte, i int) int {
	for i+8 <= len(b) {
		mask := stringDelimiters(binary.LittleEndian.Uint64(b[i:])) & highBits
		if mask != 0 {
			return i + (bits.TrailingZeros64(mask) >> 3)
		}
		i += 8
	}
	for i < len(b) && b[i] != '"' && b[i] != '\\' && b[i] >= 0x20 {
		i++
	}
	return i
}

func decodedRunBytes(run []byte) int {
	if utf8.Valid(run) {
		return len(run)
	}
	decoded := 0
	for len(run) > 0 {
		size, bytes := utf8At(run)
		decoded += bytes
		run = run[size:]
	}
	return decoded
}

func plainRun(b []byte, i int) int {
	if i+8 > len(b) {
		return 0
	}
	v := binary.LittleEndian.Uint64(b[i:])
	mask := (stringDelimiters(v) | v) & highBits
	if mask == 0 {
		return 8
	}
	return bits.TrailingZeros64(mask) >> 3
}

func escapeAt(b []byte, i int) (next, size int, ok bool) {
	if i+1 < len(b) && shortEscapes[b[i+1]] {
		return i + 2, 1, true
	}
	return unicodeEscapeAt(b, i)
}

func utf8At(b []byte) (size, decoded int) {
	r, size := utf8.DecodeRune(b)
	if r == utf8.RuneError && size == 1 {
		return 1, utf8.RuneLen(unicode.ReplacementChar)
	}
	return size, size
}

var shortEscapes = [256]bool{'"': true, '\\': true, '/': true, 'b': true, 'f': true, 'n': true, 'r': true, 't': true}

// why: JSON writes a rune above U+FFFF as a pair of surrogate escapes (RFC 8259, section 7), which decode to one
// four-byte rune.
func unicodeEscapeAt(b []byte, i int) (next, size int, ok bool) {
	if i+1 >= len(b) || b[i+1] != 'u' {
		return 0, 0, false
	}
	r1, ok := hex4At(b, i+2)
	if !ok {
		return 0, 0, false
	}
	next = i + 6
	if r1 >= 0xD800 && r1 <= 0xDBFF && next+1 < len(b) && b[next] == '\\' && b[next+1] == 'u' {
		if r2, ok := hex4At(b, next+2); ok && r2 >= 0xDC00 && r2 <= 0xDFFF {
			return next + 6, 4, true
		}
	}
	if r1 >= 0xD800 && r1 <= 0xDFFF {
		r1 = unicode.ReplacementChar
	}
	return next, utf8.RuneLen(r1), true
}

func hex4At(b []byte, i int) (rune, bool) {
	if i+4 > len(b) || !isHexDigit(b[i]) || !isHexDigit(b[i+1]) || !isHexDigit(b[i+2]) || !isHexDigit(b[i+3]) {
		return 0, false
	}
	return parseHex4(b[i : i+4]), true
}

func (s *jsonScanner) scanLiteral(lit string) error {
	if s.pos+len(lit) > len(s.raw) {
		return errInvalidJSON
	}
	for i := range len(lit) {
		if s.raw[s.pos+i] != lit[i] {
			return errInvalidJSON
		}
	}
	s.pos += len(lit)
	return nil
}

func (s *jsonScanner) scanNumber() error {
	b := s.raw
	i := s.pos
	n := len(b)
	if i < n && b[i] == '-' {
		i++
	}
	if i >= n {
		return errInvalidJSON
	}
	if b[i] == '0' {
		i++
	} else if b[i] >= '1' && b[i] <= '9' {
		i++
		for i < n && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	} else {
		return errInvalidJSON
	}
	if i < n && b[i] == '.' {
		i++
		if i >= n || b[i] < '0' || b[i] > '9' {
			return errInvalidJSON
		}
		for i < n && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	}
	if i < n && (b[i] == 'e' || b[i] == 'E') {
		i++
		if i < n && (b[i] == '+' || b[i] == '-') {
			i++
		}
		if i >= n || b[i] < '0' || b[i] > '9' {
			return errInvalidJSON
		}
		for i < n && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	}
	s.pos = i
	return nil
}

func asciiEqualFold(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		ca, cb := a[i], b[i]
		if ca == cb {
			continue
		}
		if ca >= 'a' && ca <= 'z' {
			ca -= 'a' - 'A'
		}
		if cb >= 'a' && cb <= 'z' {
			cb -= 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

func foldASCIIOrUnicode(s string) string {
	return strings.Map(foldRune, s)
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func isHexBytes(b []byte) bool {
	if len(b) < 2 {
		return false
	}
	for _, c := range b {
		if !isHexDigit(c) {
			return false
		}
	}
	return true
}

func hexVal(c byte) rune {
	switch {
	case c >= '0' && c <= '9':
		return rune(c - '0')
	case c >= 'a' && c <= 'f':
		return rune(c-'a') + 10
	default:
		return rune(c-'A') + 10
	}
}

func parseHex4(b []byte) rune {
	return hexVal(b[0])<<12 | hexVal(b[1])<<8 | hexVal(b[2])<<4 | hexVal(b[3])
}

func decodeStringPrefix(tok []byte, limit int, dst []byte) []byte {
	return appendDecodedPrefix(dst, tok, limit)
}

func appendDecodedPrefix(dst []byte, tok []byte, limit int) []byte {
	b := tok[1 : len(tok)-1]
	for i := 0; i < len(b) && len(dst) < limit; {
		c := b[i]
		if c == '\\' {
			i++
			switch b[i] {
			case '"', '\\', '/':
				dst = append(dst, b[i])
				i++
			case 'b':
				dst = append(dst, '\b')
				i++
			case 'f':
				dst = append(dst, '\f')
				i++
			case 'n':
				dst = append(dst, '\n')
				i++
			case 'r':
				dst = append(dst, '\r')
				i++
			case 't':
				dst = append(dst, '\t')
				i++
			case 'u':
				r1 := parseHex4(b[i+1 : i+5])
				i += 5
				if r1 >= 0xD800 && r1 <= 0xDBFF && i+6 <= len(b) && b[i] == '\\' && b[i+1] == 'u' {
					r2 := parseHex4(b[i+2 : i+6])
					if r2 >= 0xDC00 && r2 <= 0xDFFF {
						i += 6
						r1 = 0x10000 + ((r1 - 0xD800) << 10) + (r2 - 0xDC00)
					} else {
						r1 = unicode.ReplacementChar
					}
				} else if r1 >= 0xD800 && r1 <= 0xDFFF {
					r1 = unicode.ReplacementChar
				}
				dst = utf8.AppendRune(dst, r1)
			}
			continue
		}
		if c < 0x80 {
			dst = append(dst, c)
			i++
			continue
		}
		r, sz := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && sz == 1 {
			dst = utf8.AppendRune(dst, unicode.ReplacementChar)
		} else {
			dst = append(dst, b[i:i+sz]...)
		}
		i += sz
	}
	if len(dst) > limit {
		return dst[:limit]
	}
	return dst
}

func containsNonASCII(b []byte) bool {
	return slices.ContainsFunc(b, func(c byte) bool { return c >= 0x80 })
}

// foldRune is the smallest rune in r's case-fold orbit, the fold encoding/json matches struct fields by. Keys that
// fold alike count as one repeated key, so no decoder here reads a field under one spelling while a vendor reads
// the raw bytes under another.
func foldRune(r rune) rune {
	for {
		folded := unicode.SimpleFold(r)
		if folded <= r {
			return folded
		}
		r = folded
	}
}
