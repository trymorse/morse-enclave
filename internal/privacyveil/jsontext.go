package privacyveil

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode"
)

func decodeJSON(b []byte) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var root any
	if dec.Decode(&root) != nil || dec.More() {
		return nil, false
	}
	return root, true
}

func embeddedJSON(s string) (string, any, bool) {
	t := strings.TrimSpace(s)
	if len(t) < 2 || t[0] != '{' && t[0] != '[' {
		return "", nil, false
	}
	root, ok := decodeJSON([]byte(t))
	return t, root, ok
}

func Readable(text string) string {
	return respell(text, func(said string) (string, bool) { return `"` + Readable(said) + `"`, true })
}

func RewriteText(text string, f func(string) string) string {
	return f(respell(text, func(said string) (string, bool) {
		changed := RewriteText(said, f)
		if changed == said {
			return "", false
		}
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		enc.Encode(changed)
		return strings.TrimSuffix(b.String(), "\n"), true
	}))
}

func respell(text string, spell func(said string) (string, bool)) string {
	if !strings.Contains(text, `\`) {
		return text
	}
	held, _, ok := embeddedJSON(text)
	if !ok {
		return text
	}
	lead := len(text) - len(strings.TrimLeftFunc(text, unicode.IsSpace))
	dec := json.NewDecoder(strings.NewReader(held))
	dec.UseNumber()
	var out strings.Builder
	written, read, depth := 0, 0, 0
	for {
		token, err := dec.Token()
		if err != nil {
			return text
		}
		end := int(dec.InputOffset())
		switch t := token.(type) {
		case json.Delim:
			if t == '{' || t == '[' {
				depth++
			} else {
				depth--
			}
		case string:
			at := read + strings.IndexByte(held[read:end], '"')
			if !strings.Contains(held[at:end], `\`) {
				break
			}
			if spelled, ok := spell(t); ok {
				out.WriteString(held[written:at])
				out.WriteString(spelled)
				written = end
			}
		}
		read = end
		if depth == 0 {
			break
		}
	}
	if written == 0 {
		return text
	}
	return text[:lead] + out.String() + held[written:] + text[lead+len(held):]
}
