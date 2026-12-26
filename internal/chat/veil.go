package chat

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"sync"

	"morse/backend/internal/privacyveil"
)

// VeilText is one run of a request's text that a Privacy Veil scans, and the role of the message it is in.
type VeilText struct {
	Role string
	Text string
}

// veiledPartKeys are the keys each part type may carry with the Veil on, which can hold no personal detail but in the
// texts VeilTexts lists. A part of another type, or with another key, could carry text the Veil would not see.
var veiledPartKeys = map[string][]string{
	"text":        {"type", "text", "cache_control"},
	"input_text":  {"type", "text", "cache_control"},
	"refusal":     {"type", "refusal"},
	"image_url":   {"type", "image_url", "cache_control"},
	"input_audio": {"type", "input_audio"},
	"file":        {"type", "file"},
	"video_url":   {"type", "video_url"},
}

// UnveiledKinds names the parts a Privacy Veil sends as written, in the order a reply lists them.
var UnveiledKinds = []string{"image_url", "input_audio", "file", "video_url"}

// ErrUnveilable is a request with a part the Privacy Veil cannot carry, which Param names.
type ErrUnveilable struct{ Param string }

func (e *ErrUnveilable) Error() string {
	return "chat: " + e.Param + " is a part the Privacy Veil cannot carry"
}

func (r *Request) VeilTexts() ([]VeilText, error) {
	msgs, err := r.Messages()
	if err != nil {
		return nil, err
	}
	for i, m := range msgs {
		for j, p := range m.parts {
			if err := p.veilable(fmt.Sprintf("messages[%d].content[%d]", i, j)); err != nil {
				return nil, err
			}
		}
	}
	var texts []VeilText
	_, err = r.rewrite(func(role, s string) string {
		if s != "" {
			texts = append(texts, VeilText{Role: role, Text: privacyveil.Readable(s)})
		}
		return s
	}, func(n string) string { return n })
	return texts, err
}

func (p Part) veilable(at string) error {
	if p.fields == nil {
		return nil
	}
	keys, ok := veiledPartKeys[p.Type]
	if !ok {
		return &ErrUnveilable{Param: at + ".type"}
	}
	for key := range p.fields {
		if !slices.Contains(keys, key) {
			return &ErrUnveilable{Param: at + "." + key}
		}
	}
	return nil
}

// UnveiledKinds lists the kinds of part the request carries that a Privacy Veil sends as written.
func (r *Request) UnveiledKinds() []string {
	msgs, _ := r.Messages()
	var kinds []string
	for _, kind := range UnveiledKinds {
		if slices.ContainsFunc(msgs, func(m Message) bool {
			return slices.ContainsFunc(m.parts, func(p Part) bool { _, ok := p.fields[kind]; return ok })
		}) {
			kinds = append(kinds, kind)
		}
	}
	return kinds
}

type toolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

func toolCallsOf(m Message) []toolCall {
	var calls []toolCall
	json.Unmarshal(m.ToolCalls(), &calls)
	return calls
}

func (r *Request) Forwarded() []byte {
	fields := map[string]json.RawMessage{}
	names := []string{"messages", "tool_choice"}
	for _, f := range veiledFields {
		names = append(names, f.name)
	}
	for _, name := range names {
		if raw, ok := r.fields[name]; ok {
			fields[name] = raw
		}
	}
	return encodeObject(fields)
}

// Without is the request without its top-level field name.
func (r *Request) Without(name string) *Request {
	if _, ok := r.fields[name]; !ok {
		return r
	}
	out := *r
	out.fields = maps.Clone(r.fields)
	delete(out.fields, name)
	if name == "messages" {
		out.summary = messageSummary{}
	}
	out.raw = encodeObject(out.fields)
	out.messages = sync.OnceValues(out.parseMessages)
	return &out
}

func (r *Request) With(name string, raw json.RawMessage) *Request {
	out := *r
	out.fields = maps.Clone(r.fields)
	out.fields[name] = raw
	if name == "messages" {
		out.summary = messageSummary{}
	}
	if !out.hasNonASCII && containsNonASCII(raw) {
		out.hasNonASCII = true
	}
	out.raw = encodeObject(out.fields)
	out.messages = sync.OnceValues(out.parseMessages)
	return &out
}

func (r *Request) WithModel(model string) *Request {
	if r.Model == model {
		return r
	}
	raw, _ := json.Marshal(model)
	out := r.With("model", raw)
	out.Model = model
	return out
}

func (r *Request) Veiled(veil func(string) string) (*Request, error) {
	return r.rewrite(func(_, s string) string { return privacyveil.RewriteText(s, veil) }, veil)
}

// why: a sender forwards these beside messages and the checks read them, so the rewrite writes each. tool_choice holds
// only a mode and tool names, so it is checked and never rewritten; tools must be a list or the chat is malformed.
var veiledFields = []struct {
	name    string
	rewrite func(raw json.RawMessage, text, bound func(string) string) (json.RawMessage, error)
}{{"tools", rewriteField[[]any]}, {"response_format", rewriteField[any]}, {"stop", rewriteField[any]}}

// rewrite is the one walk of a request's text that both VeilTexts and Veiled make, so the Veil scans exactly what it
// rewrites.
func (r *Request) rewrite(veil func(role, s string) string, bound func(string) string) (*Request, error) {
	msgs, err := r.Messages()
	if err != nil {
		return nil, err
	}
	var list bytes.Buffer
	list.WriteByte('[')
	for i, m := range msgs {
		if i > 0 {
			list.WriteByte(',')
		}
		// why: beside the keys the rewrite writes, a veiled message keeps those whose value no check reads, such as its
		// role and ids, and the reasoning state Morse issued. No sender forwards any other key, so the Veil leaves it
		// out rather than refuse the chat over a detail the check would read there and no scan saw.
		fields := map[string]json.RawMessage{}
		for key, raw := range m.raw {
			if privacyveil.Unread(key) || key == reasoningStateField {
				fields[key] = raw
			}
		}
		inRole := func(s string) string { return veil(m.Role, s) }
		if content, ok := m.raw["content"]; ok {
			if fields["content"], err = veiledContent(content, inRole); err != nil {
				return nil, err
			}
		}
		if calls := toolCallsOf(m); len(calls) > 0 {
			for j := range calls {
				calls[j].Function.Arguments = veiledArguments(calls[j].Function.Arguments, inRole)
			}
			fields["tool_calls"], _ = json.Marshal(calls)
		}
		for _, key := range reasoningKeys {
			if reasoning := m.replayedReasoning(key); reasoning != "" {
				fields[key], _ = json.Marshal(inRole(reasoning))
			}
		}
		list.Write(encodeObject(fields))
	}
	list.WriteByte(']')
	out := r.withMessages(list.Bytes())
	system := func(s string) string { return veil("system", s) }
	for _, f := range veiledFields {
		if raw, ok := r.fields[f.name]; ok {
			if out.fields[f.name], err = f.rewrite(raw, system, bound); err != nil {
				return nil, err
			}
		}
	}
	out.raw = encodeObject(out.fields)
	return out, nil
}

func veiledContent(content json.RawMessage, veil func(string) string) (json.RawMessage, error) {
	if out, ok := veiledString(content, veil); ok {
		return out, nil
	}
	var parts []json.RawMessage
	if err := json.Unmarshal(content, &parts); err != nil {
		return nil, errMalformedMessages
	}
	for i, raw := range parts {
		if out, ok := veiledString(raw, veil); ok {
			parts[i] = out
			continue
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			return nil, errMalformedMessages
		}
		for _, key := range []string{"text", "refusal"} {
			if out, ok := veiledString(fields[key], veil); ok {
				fields[key] = out
			}
		}
		if file, ok := fields["file"]; ok {
			var f map[string]json.RawMessage
			if json.Unmarshal(file, &f) == nil {
				if out, ok := veiledString(f["filename"], veil); ok {
					f["filename"] = out
					fields["file"] = encodeObject(f)
				}
			}
		}
		parts[i] = encodeObject(fields)
	}
	return json.Marshal(parts)
}

// why: a null holds no text and stays null, or the vendor would be sent an empty string the caller never wrote.
func veiledString(raw json.RawMessage, veil func(string) string) (json.RawMessage, bool) {
	var text *string
	if err := json.Unmarshal(raw, &text); err != nil {
		return nil, false
	}
	if text == nil {
		return raw, true
	}
	return marshalString(veil(*text)), true
}

func veiledArguments(arguments string, veil func(string) string) string {
	out, err := rewriteJSON([]byte(arguments), true, veil)
	if err != nil {
		return veil(arguments)
	}
	return string(out)
}

func rewriteField[T any](raw json.RawMessage, text, bound func(string) string) (json.RawMessage, error) {
	var value T
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&value); err != nil {
		return nil, errMalformedMessages
	}
	return json.Marshal(privacyveil.Rewrite(value, text, bound))
}

var errNotJSON = errors.New("chat: not one JSON value")

// rewriteJSON rewrites each string leaf of raw, and with keysAndNumbers each object key and each number too, in
// order, keeping every other value as it was. A number whose text changes becomes a string. Strings are written with
// no HTML escaping, so text a model reads is unchanged but where f changes it.
func rewriteJSON(raw []byte, keysAndNumbers bool, f func(string) string) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out bytes.Buffer
	type frame struct {
		object bool
		n      int
	}
	var stack []frame
	values := 0
	// place writes the separator a token needs where it stands, and reports whether the token is an object's key.
	place := func() bool {
		if len(stack) == 0 {
			values++
			return false
		}
		top := &stack[len(stack)-1]
		key := top.object && top.n%2 == 0
		switch {
		case top.object && !key:
			out.WriteByte(':')
		case top.n > 0:
			out.WriteByte(',')
		}
		top.n++
		return key
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if d, ok := tok.(json.Delim); ok {
			if d == '{' || d == '[' {
				place()
				out.WriteByte(byte(d))
				stack = append(stack, frame{object: d == '{'})
			} else {
				out.WriteByte(byte(d))
				stack = stack[:len(stack)-1]
			}
			continue
		}
		key := place()
		switch t := tok.(type) {
		case string:
			if !key || keysAndNumbers {
				t = f(t)
			}
			out.Write(marshalString(t))
		case json.Number:
			if keysAndNumbers {
				if changed := f(t.String()); changed != t.String() {
					out.Write(marshalString(changed))
					continue
				}
			}
			out.WriteString(t.String())
		case bool:
			out.WriteString(strconv.FormatBool(t))
		case nil:
			out.WriteString("null")
		}
	}
	if values != 1 || len(stack) != 0 {
		return nil, errNotJSON
	}
	return out.Bytes(), nil
}

// marshalString is s as a JSON string, with no HTML escaping.
func marshalString(s string) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.Encode(s)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}
