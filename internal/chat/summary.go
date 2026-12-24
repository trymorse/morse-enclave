package chat

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// why: a long chat repeats the same few keys, roles and part types in every message, so the scanner returns these
// names without copying them out of the body, which would allocate one string per key per message.
var (
	messageKeys = []string{"role", "content", "tool_calls", "reasoning_content", "reasoning"}
	roleNames   = []string{"user", "assistant", "tool", "system", "developer"}
	partKeys    = []string{"type", "text", "image_url", "video_url", "audio_url", "file_url", "file", "input_audio"}
	partTypes   = []string{"text", "image_url", "video_url"}
)

func interned(b []byte, names []string) string {
	for _, name := range names {
		if string(b) == name {
			return name
		}
	}
	return string(b)
}

func (s *jsonScanner) scanMessagesArray() error {
	if err := s.countValue(); err != nil {
		return err
	}
	s.pos++
	s.depth++
	defer func() { s.depth-- }()

	s.summary.valid = true
	s.skipWS()
	if s.pos >= len(s.raw) {
		return errInvalidJSON
	}
	if s.raw[s.pos] == ']' {
		s.pos++
		return nil
	}
	elements := 0
	for {
		elements++
		if elements > MaxMessages {
			return ErrTooManyMessages
		}
		if s.summary.valid && s.pos < len(s.raw) && s.raw[s.pos] == '{' {
			if err := s.scanMessageObject(); err != nil {
				return err
			}
		} else {
			s.summary.valid = false
			if err := s.scanValue(); err != nil {
				return err
			}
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

func (s *jsonScanner) scanMessageObject() error {
	if err := s.countValue(); err != nil {
		return err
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
		s.summary.valid = false
		return nil
	}

	var (
		role           string
		hasRole        bool
		msgTextBytes   int
		contentRaw     []byte
		contentKind    uint8
		contentHasEsc  bool
		toolCallsLen   int
		hasToolCalls   bool
		reasoningCLen  int
		reasoningLen   int
		msgOpeningBuf  []byte
		msgSystemBuf   strings.Builder
		msgSystemOK    bool
		contentScanned bool
	)

	for {
		if s.pos >= len(s.raw) || s.raw[s.pos] != '"' {
			return errInvalidJSON
		}
		kStart, kEnd, hasEsc, nonASCII, err := s.scanStringBounds()
		if err != nil {
			return err
		}
		keyStr, err := s.recordObjectKey(keyBase, &keySet, &complexKeys, kStart, kEnd, hasEsc, nonASCII, false)
		if err != nil {
			return err
		}
		if keyStr == "" && !hasEsc {
			keyStr = interned(s.raw[kStart+1:kEnd-1], messageKeys)
		} else if keyStr == "" {
			if err := json.Unmarshal(s.raw[kStart:kEnd], &keyStr); err != nil {
				return errInvalidJSON
			}
		}
		s.skipWS()
		if s.pos >= len(s.raw) || s.raw[s.pos] != ':' {
			return errInvalidJSON
		}
		s.pos++
		s.skipWS()
		if s.pos >= len(s.raw) {
			return errInvalidJSON
		}
		vStart := s.pos
		switch keyStr {
		case "role":
			if s.raw[s.pos] == '"' {
				if err := s.countValue(); err != nil {
					return err
				}
				rs, re, rEsc, _, err := s.scanStringBounds()
				if err != nil {
					return err
				}
				if rEsc {
					if err := json.Unmarshal(s.raw[rs:re], &role); err != nil {
						return errInvalidJSON
					}
				} else {
					role = interned(s.raw[rs+1:re-1], roleNames)
				}
				hasRole = role != ""
			} else {
				s.summary.valid = false
				if err := s.scanValue(); err != nil {
					return err
				}
			}
		case "content":
			contentScanned = true
			switch s.raw[s.pos] {
			case '"':
				if err := s.countValue(); err != nil {
					return err
				}
				c, err := s.scanText()
				if err != nil {
					return err
				}
				contentRaw = s.raw[c.start:c.end]
				contentKind = 1
				contentHasEsc = c.escaped || c.nonASCII
				msgTextBytes = c.decoded
				if s.summary.couldLookSealed && (contentHasEsc || !isHexBytes(s.raw[c.start+1:c.end-1])) {
					s.summary.couldLookSealed = false
				}
			case '[':
				contentKind = 2
				s.summary.couldLookSealed = false
				wantSystem := !s.summary.hasSystem && (!hasRole || role == "system")
				textBytes, openText, sysOK, ok, err := s.scanContentArray(wantSystem, &msgSystemBuf)
				if err != nil {
					return err
				}
				if !ok {
					s.summary.valid = false
				}
				msgSystemOK = sysOK
				msgTextBytes = textBytes
				msgOpeningBuf = openText
			case 'n':
				// why: agent clients send null content beside an assistant's tool calls. parseMessages reads null content
				// as one empty text part, which adds nothing to any answer and is never a sealed body, so the summary
				// holds and the open skips the full read.
				if err := s.scanValue(); err != nil {
					return err
				}
				s.summary.couldLookSealed = false
			default:
				s.summary.valid = false
				if err := s.scanValue(); err != nil {
					return err
				}
			}
		case "tool_calls":
			if err := s.scanValue(); err != nil {
				return err
			}
			hasToolCalls = true
			toolCallsLen = s.pos - vStart
		case "reasoning_content":
			if s.raw[s.pos] == '"' {
				if err := s.countValue(); err != nil {
					return err
				}
				r, err := s.scanText()
				if err != nil {
					return err
				}
				reasoningCLen = r.decoded
			} else {
				if err := s.scanValue(); err != nil {
					return err
				}
			}
		case "reasoning":
			if s.raw[s.pos] == '"' {
				if err := s.countValue(); err != nil {
					return err
				}
				r, err := s.scanText()
				if err != nil {
					return err
				}
				reasoningLen = r.decoded
			} else {
				if err := s.scanValue(); err != nil {
					return err
				}
			}
		default:
			if err := s.scanValue(); err != nil {
				return err
			}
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
			goto done
		default:
			return errInvalidJSON
		}
	}

done:
	if !hasRole {
		s.summary.valid = false
	}
	if !s.summary.valid {
		return nil
	}
	if !contentScanned {
		s.summary.couldLookSealed = false
	}
	s.summary.count++
	s.summary.promptTextBytes += msgTextBytes
	if role == "assistant" {
		if hasToolCalls {
			s.summary.promptTextBytes += toolCallsLen
			s.summary.allPlainText = false
		}
		if reasoningCLen > 0 {
			s.summary.promptTextBytes += reasoningCLen
		} else if reasoningLen > 0 {
			s.summary.promptTextBytes += reasoningLen
		}
	}
	if role == "user" {
		s.summary.lastUserTextBytes = msgTextBytes
	}

	if role == "system" && !s.summary.hasSystem {
		s.summary.hasSystem = true
		switch contentKind {
		case 1:
			if !contentHasEsc {
				s.summary.firstSystemText = string(contentRaw[1 : len(contentRaw)-1])
			} else {
				var txt string
				_ = json.Unmarshal(contentRaw, &txt)
				s.summary.firstSystemText = txt
			}
		case 2:
			if msgSystemOK {
				s.summary.firstSystemText = msgSystemBuf.String()
			}
		}
	}

	if !s.openingDone {
		if s.openingHash == nil {
			s.openingHash = sha256.New()
			s.openingHash.Write([]byte("opening"))
		}
		var openText []byte
		switch contentKind {
		case 1:
			if !contentHasEsc {
				inner := contentRaw[1 : len(contentRaw)-1]
				if len(inner) > openingTextCap {
					inner = inner[:openingTextCap]
				}
				openText = inner
			} else {
				openText = decodeStringPrefix(contentRaw, openingTextCap, s.openingBuf[:0])
				s.openingBuf = openText
			}
		case 2:
			openText = msgOpeningBuf
		}
		if len(openText) > 0 {
			s.openingHasText = true
		}
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(role)))
		s.openingHash.Write(lenBuf[:])
		s.openingHash.Write([]byte(role))
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(openText)))
		s.openingHash.Write(lenBuf[:])
		s.openingHash.Write(openText)
		if role == "user" {
			s.openingDone = true
			if s.openingHasText {
				s.openingHash.Sum(s.summary.openingDigest[:0])
				s.summary.hasOpeningDigest = true
			}
		}
	}
	return nil
}

func (s *jsonScanner) scanContentArray(wantSystem bool, sysBuf *strings.Builder) (int, []byte, bool, bool, error) {
	if err := s.countValue(); err != nil {
		return 0, nil, false, false, err
	}
	s.pos++
	s.depth++
	defer func() { s.depth-- }()

	s.skipWS()
	if s.pos >= len(s.raw) {
		return 0, nil, false, false, errInvalidJSON
	}
	if s.raw[s.pos] == ']' {
		s.pos++
		return 0, nil, wantSystem, true, nil
	}

	var totalText int
	var openText []byte
	valid := true
	sysAllText := wantSystem
	for {
		if s.pos >= len(s.raw) {
			return 0, nil, false, false, errInvalidJSON
		}
		switch s.raw[s.pos] {
		case '"':
			if err := s.countValue(); err != nil {
				return 0, nil, false, false, err
			}
			p, err := s.scanText()
			if err != nil {
				return 0, nil, false, false, err
			}
			s.summary.allPlainText = false
			sysAllText = false
			totalText += p.decoded
			if !s.openingDone && len(openText) < openingTextCap {
				openText = appendOpeningText(openText, s.raw[p.start:p.end], !p.escaped && !p.nonASCII)
			}
		case '{':
			pStart := s.pos
			part, err := s.scanPartObject(sysAllText, sysBuf, !s.openingDone && len(openText) < openingTextCap, &openText)
			if err != nil {
				return 0, nil, false, false, err
			}
			totalText += part.textBytes
			if part.hasImage {
				s.summary.hasImage = true
			}
			if part.hasVideo {
				s.summary.hasVideo = true
			}
			if !part.hasText {
				s.summary.allCounted = false
				s.summary.allPlainText = false
				sysAllText = false
			} else if part.partType != "text" {
				s.summary.allPlainText = false
				sysAllText = false
			}
			if part.hasMedia && !s.countPartMedia(s.raw[pStart:s.pos]) {
				valid = false
			}
		default:
			valid = false
			if err := s.scanValue(); err != nil {
				return 0, nil, false, false, err
			}
		}
		s.skipWS()
		if s.pos >= len(s.raw) {
			return 0, nil, false, false, errInvalidJSON
		}
		switch s.raw[s.pos] {
		case ',':
			s.pos++
			s.skipWS()
		case ']':
			s.pos++
			if !sysAllText && sysBuf != nil {
				sysBuf.Reset()
			}
			return totalText, openText, sysAllText, valid, nil
		default:
			return 0, nil, false, false, errInvalidJSON
		}
	}
}

type partScan struct {
	partType  string
	textBytes int
	hasText   bool
	hasMedia  bool
	hasImage  bool
	hasVideo  bool
	textRaw   []byte
	textEsc   bool
}

func (s *jsonScanner) scanPartKey(keyBase int, keySet *map[string]struct{}, complexKeys *bool) (string, error) {
	if s.pos >= len(s.raw) || s.raw[s.pos] != '"' {
		return "", errInvalidJSON
	}
	kStart, kEnd, hasEsc, nonASCII, err := s.scanStringBounds()
	if err != nil {
		return "", err
	}
	keyStr, err := s.recordObjectKey(keyBase, keySet, complexKeys, kStart, kEnd, hasEsc, nonASCII, false)
	if err != nil {
		return "", err
	}
	if keyStr == "" && !hasEsc {
		keyStr = interned(s.raw[kStart+1:kEnd-1], partKeys)
	} else if keyStr == "" {
		if err := json.Unmarshal(s.raw[kStart:kEnd], &keyStr); err != nil {
			return "", errInvalidJSON
		}
	}
	s.skipWS()
	if s.pos >= len(s.raw) || s.raw[s.pos] != ':' {
		return "", errInvalidJSON
	}
	s.pos++
	s.skipWS()
	if s.pos >= len(s.raw) {
		return "", errInvalidJSON
	}
	return keyStr, nil
}

func (s *jsonScanner) scanPartType(out *partScan) error {
	if s.raw[s.pos] != '"' {
		return s.scanValue()
	}
	if err := s.countValue(); err != nil {
		return err
	}
	ts, te, tEsc, _, err := s.scanStringBounds()
	if err != nil {
		return err
	}
	if tEsc {
		_ = json.Unmarshal(s.raw[ts:te], &out.partType)
	} else {
		out.partType = interned(s.raw[ts+1:te-1], partTypes)
	}
	out.hasImage = out.hasImage || out.partType == "image_url"
	out.hasVideo = out.hasVideo || out.partType == "video_url"
	return nil
}

func (s *jsonScanner) scanPartText(out *partScan) error {
	if s.raw[s.pos] != '"' {
		return s.scanValue()
	}
	if err := s.countValue(); err != nil {
		return err
	}
	t, err := s.scanText()
	if err != nil {
		return err
	}
	out.hasText = true
	out.textRaw = s.raw[t.start:t.end]
	out.textEsc = t.escaped || t.nonASCII
	out.textBytes = t.decoded
	return nil
}

func (s *jsonScanner) scanPartField(keyStr string, out *partScan) error {
	switch keyStr {
	case "type":
		return s.scanPartType(out)
	case "text":
		return s.scanPartText(out)
	case "image_url", "video_url", "audio_url", "file_url":
		out.hasImage = out.hasImage || keyStr == "image_url"
		out.hasVideo = out.hasVideo || keyStr == "video_url"
		vStart := s.pos
		ref, err := s.scanMediaRef()
		if err != nil {
			return err
		}
		out.hasMedia = true
		s.media = s.media.withURL(ref, slices.Index(attachmentKeys, keyStr), s.pos-vStart)
		return nil
	case "file", "input_audio":
		out.hasMedia = true
		s.media = s.media.with(mediaWhole)
		return s.scanValue()
	default:
		return s.scanValue()
	}
}

func appendPartText(out partScan, wantSys bool, sysBuf *strings.Builder, wantOpen bool, openText *[]byte) {
	if !out.hasText {
		return
	}
	if wantSys && out.partType == "text" {
		if !out.textEsc {
			sysBuf.Write(out.textRaw[1 : len(out.textRaw)-1])
		} else {
			var txt string
			_ = json.Unmarshal(out.textRaw, &txt)
			sysBuf.WriteString(txt)
		}
	}
	if wantOpen && (out.partType == "text" || out.partType == "") {
		*openText = appendOpeningText(*openText, out.textRaw, !out.textEsc)
	}
}

func (s *jsonScanner) scanPartObject(wantSys bool, sysBuf *strings.Builder, wantOpen bool, openText *[]byte) (partScan, error) {
	s.media = partMedia{}
	if err := s.countValue(); err != nil {
		return partScan{}, err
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
		return partScan{}, errInvalidJSON
	}
	if s.raw[s.pos] == '}' {
		s.pos++
		return partScan{}, nil
	}

	var out partScan
	for {
		keyStr, err := s.scanPartKey(keyBase, &keySet, &complexKeys)
		if err != nil {
			return partScan{}, err
		}
		if err := s.scanPartField(keyStr, &out); err != nil {
			return partScan{}, err
		}
		s.skipWS()
		if s.pos >= len(s.raw) {
			return partScan{}, errInvalidJSON
		}
		if s.raw[s.pos] == '}' {
			s.pos++
			appendPartText(out, wantSys, sysBuf, wantOpen, openText)
			return out, nil
		}
		if s.raw[s.pos] != ',' {
			return partScan{}, errInvalidJSON
		}
		s.pos++
		s.skipWS()
	}
}

func appendOpeningText(dst, tok []byte, plain bool) []byte {
	if !plain {
		return appendDecodedPrefix(dst, tok, openingTextCap)
	}
	inner := tok[1 : len(tok)-1]
	return append(dst, inner[:min(len(inner), openingTextCap-len(dst))]...)
}

func (s *jsonScanner) countPartMedia(raw []byte) bool {
	switch s.media.read {
	case mediaNone:
		return true
	case mediaInline:
		s.summary.attachments++
		s.summary.attachmentBytes += s.media.firstBytes
		return true
	case mediaWhole:
		part, err := parsePart(raw)
		if err != nil || part.checkInlineMedia() != nil {
			return false
		}
		n, bytes := part.attachment()
		s.summary.attachments += n
		s.summary.attachmentBytes += bytes
		return true
	case mediaUnread:
		return false
	default:
		panic(fmt.Sprintf("chat: unknown media read %d", s.media.read))
	}
}

// why: a part with several media keys takes the latest of these: inline when every url is a data: url, whole when a
// file or input_audio key needs parsePart, and unread when a url the pass cannot settle drops the summary.
type mediaRead uint8

const (
	mediaNone mediaRead = iota
	mediaInline
	mediaWhole
	mediaUnread
)

type partMedia struct {
	read mediaRead
	// why: Part.attachment counts only the first key in attachmentKeys order, wherever it sits in the body.
	firstRank, firstBytes int
}

func (m partMedia) with(read mediaRead) partMedia {
	m.read = max(m.read, read)
	return m
}

func (m partMedia) withURL(ref mediaRef, rank, bytes int) partMedia {
	switch ref {
	case refData:
		if m.read == mediaNone || rank < m.firstRank {
			m.firstRank, m.firstBytes = rank, bytes
		}
		return m.with(mediaInline)
	case refOther, refEscapedURL:
		return m.with(mediaUnread)
	default:
		panic(fmt.Sprintf("chat: unknown media ref %d", ref))
	}
}

type mediaRef uint8

const (
	refData mediaRef = iota
	refOther
	refEscapedURL
)

func (s *jsonScanner) scanMediaRef() (mediaRef, error) {
	switch s.raw[s.pos] {
	case '"':
		return s.scanURLString()
	case '{':
		return s.scanURLObject()
	default:
		return refOther, s.scanValue()
	}
}

func (s *jsonScanner) scanURLString() (mediaRef, error) {
	if err := s.countValue(); err != nil {
		return refOther, err
	}
	t, err := s.scanText()
	if err != nil {
		return refOther, err
	}
	if isDataURLToken(s.raw[t.start:t.end]) {
		return refData, nil
	}
	return refOther, nil
}

// why: PartURL reads an object with no url key, or with a url that is not a string, as the empty url, which
// dataurl.Parse refuses, so only a string under the exact key url can be inline.
func (s *jsonScanner) scanURLObject() (mediaRef, error) {
	if err := s.countValue(); err != nil {
		return refOther, err
	}
	if s.depth >= maxNestingDepth {
		return refOther, errInvalidJSON
	}
	s.pos++
	s.depth++
	defer func() { s.depth-- }()
	keys := urlObjectKeys{base: len(s.keys)}
	defer func() { s.keys = s.keys[:keys.base] }()
	s.skipWS()
	if s.pos < len(s.raw) && s.raw[s.pos] == '}' {
		s.pos++
		return refOther, nil
	}
	ref := refOther
	for {
		var err error
		if ref, err = s.scanURLMember(&keys, ref); err != nil {
			return refOther, err
		}
		s.skipWS()
		if s.pos >= len(s.raw) {
			return refOther, errInvalidJSON
		}
		switch s.raw[s.pos] {
		case ',':
			s.pos++
			s.skipWS()
		case '}':
			s.pos++
			return ref, nil
		default:
			return refOther, errInvalidJSON
		}
	}
}

type urlObjectKeys struct {
	base    int
	set     map[string]struct{}
	complex bool
}

func (s *jsonScanner) scanURLMember(keys *urlObjectKeys, ref mediaRef) (mediaRef, error) {
	if s.pos >= len(s.raw) || s.raw[s.pos] != '"' {
		return refOther, errInvalidJSON
	}
	kStart, kEnd, hasEsc, nonASCII, err := s.scanStringBounds()
	if err != nil {
		return refOther, err
	}
	key, err := s.recordObjectKey(keys.base, &keys.set, &keys.complex, kStart, kEnd, hasEsc, nonASCII, false)
	if err != nil {
		return refOther, err
	}
	isURL := !hasEsc && string(s.raw[kStart+1:kEnd-1]) == "url"
	s.skipWS()
	if s.pos >= len(s.raw) || s.raw[s.pos] != ':' {
		return refOther, errInvalidJSON
	}
	s.pos++
	s.skipWS()
	if s.pos >= len(s.raw) {
		return refOther, errInvalidJSON
	}
	switch {
	case isURL && s.raw[s.pos] == '"':
		return s.scanURLString()
	case isURL:
		return refOther, s.scanValue()
	case hasEsc && key == "url":
		return refEscapedURL, s.scanValue()
	default:
		return ref, s.scanValue()
	}
}

// why: dataurl.Parse refuses a url as remote media only when its first five bytes are not "data:" in any ASCII case,
// so those five decoded bytes settle the inline check without reading the rest.
func isDataURLToken(tok []byte) bool {
	var buf [8]byte
	prefix := appendDecodedPrefix(buf[:0], tok, 5)
	return asciiEqualFold(prefix, []byte("data:"))
}

// why: an escaped url key, or a ref the scanner refuses, is left to PartURL, which decodes it as encoding/json does.
func mediaRefOf(ref []byte) (mediaRef, bool) {
	s := jsonScanner{raw: ref, exactKeys: true}
	s.skipWS()
	if s.pos >= len(ref) {
		return refOther, false
	}
	got, err := s.scanMediaRef()
	return got, err == nil && got != refEscapedURL
}
