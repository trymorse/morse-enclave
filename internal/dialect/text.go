package dialect

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"strings"
	"unicode/utf8"
)

// why: most of an agent's body is file text that passes to the chat body unchanged; copying its JSON string costs
// a fraction of decoding and encoding it. A Text is valid UTF-8 with no surrogate escape, as encoding/json wrote.
type Text struct{ quoted []byte }

func TextOf(s string) Text {
	quoted, _ := jsontext.AppendQuote(nil, s)
	return Text{quoted: quoted}
}

// why: a string with invalid UTF-8 or a surrogate escape is decoded and quoted again, turning each fault into
// U+FFFD as encoding/json did, so a model host never reads a lone surrogate.
func textOfJSON(quoted []byte) (Text, error) {
	if utf8.Valid(quoted) && !surrogateEscape(quoted) {
		return Text{quoted: bytes.Clone(quoted)}, nil
	}
	var s string
	if err := jsonv2.Unmarshal(quoted, &s, JSONOptions); err != nil {
		return Text{}, err
	}
	return TextOf(s), nil
}

// why: an escaped backslash followed by ud also matches; that string only takes the slower way.
func surrogateEscape(quoted []byte) bool {
	return bytes.Contains(quoted, []byte(`\ud`)) || bytes.Contains(quoted, []byte(`\uD`))
}

func (t Text) String() string {
	var s string
	_ = jsonv2.Unmarshal(t.quoted, &s, JSONOptions)
	return s
}

func (t Text) Empty() bool { return len(t.quoted) <= 2 }

func JoinText(texts []Text, sep string) Text {
	if len(texts) == 1 {
		return texts[0]
	}
	parts := make([]string, len(texts))
	for i, t := range texts {
		parts[i] = t.String()
	}
	return TextOf(strings.Join(parts, sep))
}

func ReadText(dec *jsontext.Decoder, into *Text) (bool, error) {
	kind := dec.PeekKind()
	if kind == 'n' {
		_, err := dec.ReadToken()
		return true, err
	}
	if kind != '"' {
		return false, dec.SkipValue()
	}
	v, err := dec.ReadValue()
	if err != nil {
		return false, err
	}
	*into, err = textOfJSON(v)
	return err == nil, err
}

func ReadOptionalText(dec *jsontext.Decoder, into **Text) (bool, error) {
	if dec.PeekKind() == 'n' {
		_, err := dec.ReadToken()
		*into = nil
		return true, err
	}
	var t Text
	fit, err := ReadText(dec, &t)
	if fit {
		*into = &t
	}
	return fit, err
}
