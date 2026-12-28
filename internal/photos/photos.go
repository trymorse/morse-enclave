package photos

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"

	"morse/backend/internal/clip"
	"morse/backend/internal/uuid"
)

const (
	Header = "Morse-Photos"
	Scheme = "morse-photo:"
	MaxIDs = 128

	Step     = 64 << 10
	MaxPlain = 1 << 20

	clipLabel = "morse-photo-v1\x00"
	frontSize = 1 + 4
	idLen     = 36
)

var MaxSealed = clip.SealedSize(MaxPlain)

var (
	ErrGone     = errors.New("photos: a photo the message names is missing or does not open")
	ErrTooBig   = errors.New("photos: the rebuilt body is over the limit")
	ErrExpanded = errors.New("photos: the rebuilt body expands past its copies' budget")
	errPicture  = errors.New("photos: the picture does not fit a copy")
)

type ID [16]byte

func ParseID(s string) (ID, bool) {
	id, ok := uuid.Parse(s)
	return id, ok && uuid.Format(id) == s
}

func NewID() ID { return uuid.New() }

func (id ID) Encode() string { return uuid.Format(id) }

// why: String and GoString hide the id, so no log line or error that prints one by accident holds it.
func (ID) String() string { return "photo" }

func (ID) GoString() string { return "photo" }

func ParseHeader(header http.Header) ([]ID, bool) {
	var ids []ID
	for _, line := range header.Values(Header) {
		for text := range strings.SplitSeq(line, ",") {
			id, ok := ParseID(strings.Trim(text, " \t"))
			if !ok || len(ids) == MaxIDs {
				return nil, false
			}
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	return ids, true
}

func FormatHeader(ids []ID) string {
	texts := make([]string, len(ids))
	for n, id := range ids {
		texts[n] = id.Encode()
	}
	return strings.Join(texts, ",")
}

func plainSize(sealed int64) (int64, bool) {
	plain, err := clip.PlainSize(sealed)
	return plain, err == nil && plain > 0 && plain <= MaxPlain && plain%Step == 0
}

func OnStep(sealed int64) bool {
	_, ok := plainSize(sealed)
	return ok
}

type MediaType uint8

const (
	PNG MediaType = iota + 1
	JPEG
	WebP
	GIF
)

var mediaTypes = [...]string{PNG: "image/png", JPEG: "image/jpeg", WebP: "image/webp", GIF: "image/gif"}

func (m MediaType) valid() bool { return m >= PNG && m <= GIF }

func (m MediaType) String() string {
	if !m.valid() {
		return ""
	}
	return mediaTypes[m]
}

type Copy struct {
	ID     ID
	Sealed []byte
}

type Picture struct {
	Media MediaType
	Bytes []byte
}

var maxURLPrefix = func() int {
	longest := 0
	for _, m := range mediaTypes {
		longest = max(longest, len(m))
	}
	return len("data:") + longest + len(";base64,")
}()

func copyURLBudget(c Copy) int {
	plain, ok := plainSize(int64(len(c.Sealed)))
	if !ok {
		return 0
	}
	return maxURLPrefix + base64.StdEncoding.EncodedLen(int(plain)-frontSize)
}

func (p Picture) urlLen() int {
	return len("data:") + len(p.Media.String()) + len(";base64,") + base64.StdEncoding.EncodedLen(len(p.Bytes))
}

func (p Picture) appendURL(b []byte) []byte {
	b = append(append(append(b, "data:"...), p.Media.String()...), ";base64,"...)
	return base64.StdEncoding.AppendEncode(b, p.Bytes)
}

func clipName(id ID) string { return clipLabel + id.Encode() }

func Seal(key clip.Key, id ID, p Picture) (Copy, error) {
	size := frontSize + len(p.Bytes)
	if !p.Media.valid() || size > MaxPlain {
		return Copy{}, errPicture
	}
	plain := make([]byte, (size+Step-1)/Step*Step)
	plain[0] = byte(p.Media)
	binary.BigEndian.PutUint32(plain[1:], uint32(len(p.Bytes)))
	copy(plain[frontSize:], p.Bytes)
	r, err := clip.Seal(key, clipName(id), bytes.NewReader(plain), int64(len(plain)))
	if err != nil {
		return Copy{}, err
	}
	sealed, err := io.ReadAll(r)
	return Copy{ID: id, Sealed: sealed}, err
}

func Open(key clip.Key, c Copy) (Picture, error) {
	if !OnStep(int64(len(c.Sealed))) {
		return Picture{}, ErrGone
	}
	r, err := clip.Open(key, clipName(c.ID), bytes.NewReader(c.Sealed))
	if err != nil {
		return Picture{}, ErrGone
	}
	size, _ := clip.PlainSize(int64(len(c.Sealed)))
	plain := make([]byte, size)
	if _, err := io.ReadFull(r, plain); err != nil {
		return Picture{}, ErrGone
	}
	n := int64(binary.BigEndian.Uint32(plain[1:]))
	media := MediaType(plain[0])
	if !media.valid() || n > size-frontSize {
		return Picture{}, ErrGone
	}
	return Picture{Media: media, Bytes: plain[frontSize : frontSize+n]}, nil
}

type name struct {
	id  ID
	key clip.Key
}

func Name(id ID, key clip.Key) string { return Scheme + id.Encode() + "." + key.Encode() }

func parseName(s string) (name, bool) {
	text, ok := strings.CutPrefix(s, Scheme)
	if !ok || len(text) < idLen+1 || text[idLen] != '.' {
		return name{}, false
	}
	id, ok := ParseID(text[:idLen])
	if !ok {
		return name{}, false
	}
	key, err := clip.ParseKey(text[idLen+1:])
	return name{id: id, key: key}, err == nil
}
