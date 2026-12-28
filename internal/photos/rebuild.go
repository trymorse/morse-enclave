package photos

import (
	"bytes"
	"encoding/json"
	"math"
)

type span struct{ from, to int }

func Rebuild(body []byte, copies []Copy, limit int) ([]byte, error) {
	spans := namedIn(body)
	if len(spans) == 0 {
		return body, nil
	}
	opened := map[name]Picture{}
	named := make([]name, len(spans))
	var namedBytes, writtenBytes int
	overflow := false
	for n, s := range spans {
		at, ok := parseName(string(body[s.from:s.to]))
		if !ok {
			return nil, ErrGone
		}
		picture, held := opened[at]
		if !held {
			var err error
			if picture, err = openFrom(copies, at); err != nil {
				return nil, err
			}
			opened[at] = picture
		}
		named[n] = at
		namedBytes += s.to - s.from
		urlLen := picture.urlLen()
		if urlLen > math.MaxInt-writtenBytes {
			overflow = true
		} else {
			writtenBytes += urlLen
		}
	}
	base := len(body) - namedBytes
	if overflow || writtenBytes > math.MaxInt-base {
		return nil, ErrTooBig
	}
	size := base + writtenBytes
	if size > limit {
		return nil, ErrTooBig
	}
	if size > len(body) && size-len(body) > copiesURLBudget(copies) {
		return nil, ErrExpanded
	}
	rebuilt := make([]byte, 0, size)
	from := 0
	for n, s := range spans {
		rebuilt = append(rebuilt, body[from:s.from]...)
		rebuilt = opened[named[n]].appendURL(rebuilt)
		from = s.to
	}
	return append(rebuilt, body[from:]...), nil
}

func copiesURLBudget(copies []Copy) int {
	var total int
	for _, c := range copies {
		add := copyURLBudget(c)
		if add > math.MaxInt-total {
			return math.MaxInt
		}
		total += add
	}
	return total
}

func openFrom(copies []Copy, at name) (Picture, error) {
	for _, c := range copies {
		if c.ID == at.id {
			return Open(at.key, c)
		}
	}
	return Picture{}, ErrGone
}

type frame struct {
	object  bool
	wantKey bool
	under   string
	key     string
}

func (f frame) names(value []byte) bool {
	return f.object && !f.wantKey && f.key == "url" && f.under == "image_url" && bytes.HasPrefix(value, []byte(Scheme))
}

// why: a body that is not JSON names nothing here, so the chat decoder refuses it as it does today.
func namedIn(body []byte) []span {
	if !bytes.Contains(body, []byte(Scheme)) || !json.Valid(body) {
		return nil
	}
	var spans []span
	frames := []frame{{}}
	for at := 0; at < len(body); at++ {
		top := &frames[len(frames)-1]
		switch body[at] {
		case '{':
			frames = append(frames, frame{object: true, wantKey: true, under: top.key})
		case '[':
			frames = append(frames, frame{})
		case '}', ']':
			frames = frames[:len(frames)-1]
		case ',':
			top.wantKey = top.object
		case ':':
			top.wantKey = false
		case '"':
			end := stringEnd(body, at+1)
			value := body[at+1 : end]
			switch {
			case top.object && top.wantKey:
				top.key = string(value)
			case top.names(value):
				spans = append(spans, span{at + 1, end})
			}
			at = end
		}
	}
	return spans
}

func stringEnd(body []byte, at int) int {
	for body[at] != '"' {
		if body[at] == '\\' {
			at++
		}
		at++
	}
	return at
}
