package dialect

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
)

type ChatBody struct {
	Settings
	Messages []ChatMessage
}

type Settings struct {
	Model               string         `json:"model"`
	Stream              bool           `json:"stream"`
	Provider            jsontext.Value `json:"provider,omitzero"`
	PrivacyVeil         jsontext.Value `json:"privacy_veil,omitzero"`
	MaxCompletionTokens int            `json:"max_completion_tokens,omitzero"`
	Tools               []Tool         `json:"tools,omitzero"`
	ToolChoice          ToolChoice     `json:"tool_choice,omitzero"`
	ParallelToolCalls   *bool          `json:"parallel_tool_calls,omitzero"`
	ReasoningEffort     string         `json:"reasoning_effort,omitzero"`
	ResponseFormat      ResponseFormat `json:"response_format,omitzero"`
	TopK                jsontext.Value `json:"top_k,omitzero"`
	Stop                []string       `json:"stop,omitzero"`
	Temperature         *float64       `json:"temperature,omitzero"`
	TopP                *float64       `json:"top_p,omitzero"`
}

// why: an encoder scans every string it writes again; writing messages by hand copies each Text as it came.
func (b ChatBody) Marshal() ([]byte, error) {
	settings, err := jsonv2.Marshal(b.Settings, JSONOptions)
	if err != nil {
		return nil, err
	}
	out := appendMessages(append(make([]byte, 0, b.size()+len(settings)), `{"messages":`...), b.Messages)
	return append(append(out, ','), settings[1:]...), nil
}

func (b ChatBody) size() int {
	n := 0
	for _, m := range b.Messages {
		n += 64 + len(m.ReasoningContent)
		switch c := m.Content.(type) {
		case Text:
			n += len(c.quoted)
		case PartsContent:
			for _, p := range c {
				n += partSize(p)
			}
		case nil, NoContent:
		}
		for _, call := range m.ToolCalls {
			n += 64 + len(call.Function.Arguments.quoted)
		}
	}
	return n
}

func partSize(p ChatPart) int {
	switch p := p.(type) {
	case TextPart:
		return 32 + len(p.Text.quoted)
	case ImagePart:
		return 64 + len(p.URL)
	}
	panic("dialect: unreachable ChatPart")
}

// why: AppendQuote writes invalid UTF-8 as U+FFFD, as encoding/json did, and reports it; that report is not a fault.
func appendQuoted(b []byte, s string) []byte {
	b, _ = jsontext.AppendQuote(b, s)
	return b
}

func appendText(b []byte, t Text) []byte {
	if t.quoted == nil {
		return append(b, `""`...)
	}
	return append(b, t.quoted...)
}

func appendMessages(b []byte, messages []ChatMessage) []byte {
	if messages == nil {
		return append(b, "null"...)
	}
	b = append(b, '[')
	for i, m := range messages {
		if i > 0 {
			b = append(b, ',')
		}
		b = appendMessage(b, m)
	}
	return append(b, ']')
}

func appendMessage(b []byte, m ChatMessage) []byte {
	b = appendQuoted(append(b, `{"role":`...), m.Role)
	b = appendContent(append(b, `,"content":`...), m.Content)
	if m.ReasoningContent != "" {
		b = appendQuoted(append(b, `,"reasoning_content":`...), m.ReasoningContent)
	}
	if m.ToolCallID != "" {
		b = appendQuoted(append(b, `,"tool_call_id":`...), m.ToolCallID)
	}
	if len(m.ToolCalls) > 0 {
		b = append(b, `,"tool_calls":[`...)
		for i, call := range m.ToolCalls {
			if i > 0 {
				b = append(b, ',')
			}
			b = appendQuoted(append(b, `{"id":`...), call.ID)
			b = appendQuoted(append(b, `,"type":"function","function":{"name":`...), call.Function.Name)
			b = append(appendText(append(b, `,"arguments":`...), call.Function.Arguments), "}}"...)
		}
		b = append(b, ']')
	}
	return append(b, '}')
}

func appendContent(b []byte, c Content) []byte {
	switch c := c.(type) {
	case nil, NoContent:
		return append(b, "null"...)
	case Text:
		return appendText(b, c)
	case PartsContent:
		b = append(b, '[')
		for i, p := range c {
			if i > 0 {
				b = append(b, ',')
			}
			b = appendPart(b, p)
		}
		return append(b, ']')
	}
	panic("dialect: unreachable Content")
}

func appendPart(b []byte, p ChatPart) []byte {
	switch p := p.(type) {
	case TextPart:
		return append(appendText(append(b, `{"type":"text","text":`...), p.Text), '}')
	case ImagePart:
		b = appendQuoted(append(b, `{"type":"image_url","image_url":{"url":`...), p.URL)
		if p.Detail != "" {
			b = appendQuoted(append(b, `,"detail":`...), p.Detail)
		}
		return append(b, "}}"...)
	}
	panic("dialect: unreachable ChatPart")
}

type ChatMessage struct {
	Role             string
	Content          Content
	ReasoningContent string
	ToolCallID       string
	ToolCalls        []ChatToolCall
}

//sumtype:decl
type Content interface{ isContent() }

type PartsContent []ChatPart

type NoContent struct{}

func (Text) isContent()         {}
func (PartsContent) isContent() {}
func (NoContent) isContent()    {}

//sumtype:decl
type ChatPart interface{ isPart() }

type TextPart struct{ Text Text }

type ImagePart struct{ URL, Detail string }

func (TextPart) isPart()  {}
func (ImagePart) isPart() {}

type ChatToolCall struct {
	ID       string
	Function FunctionCall
}

type FunctionCall struct {
	Name      string
	Arguments Text
}

func Call(id, name string, arguments Text) ChatToolCall {
	return ChatToolCall{ID: id, Function: FunctionCall{Name: name, Arguments: arguments}}
}

type Tool struct {
	Type     string   `json:"type"`
	Function Function `json:"function"`
}

type Function struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitzero"`
	Parameters  jsontext.Value `json:"parameters,omitzero"`
	Strict      jsontext.Value `json:"strict,omitzero"`
}

func FunctionTool(f Function) Tool { return Tool{Type: "function", Function: f} }

//sumtype:decl
type ToolChoice interface{ isToolChoice() }

type ToolMode string

type NamedFunction string

func (ToolMode) isToolChoice()      {}
func (NamedFunction) isToolChoice() {}

func (n NamedFunction) MarshalJSONTo(enc *jsontext.Encoder) error {
	return writeTokens(enc, jsontext.BeginObject, jsontext.String("type"), jsontext.String("function"),
		jsontext.String("function"), jsontext.BeginObject, jsontext.String("name"), jsontext.String(string(n)),
		jsontext.EndObject, jsontext.EndObject)
}

func writeTokens(enc *jsontext.Encoder, tokens ...jsontext.Token) error {
	for _, tok := range tokens {
		if err := enc.WriteToken(tok); err != nil {
			return err
		}
	}
	return nil
}

//sumtype:decl
type ResponseFormat interface{ isResponseFormat() }

type JSONObjectFormat struct{}

type JSONSchemaFormat struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitzero"`
	Schema      jsontext.Value `json:"schema"`
	Strict      jsontext.Value `json:"strict,omitzero"`
}

func (JSONObjectFormat) isResponseFormat() {}
func (JSONSchemaFormat) isResponseFormat() {}

func (JSONObjectFormat) MarshalJSONTo(enc *jsontext.Encoder) error {
	return writeTokens(enc, jsontext.BeginObject, jsontext.String("type"), jsontext.String("json_object"), jsontext.EndObject)
}

func (f JSONSchemaFormat) MarshalJSONTo(enc *jsontext.Encoder) error {
	type schema JSONSchemaFormat
	if err := writeTokens(enc, jsontext.BeginObject, jsontext.String("type"), jsontext.String("json_schema"), jsontext.String("json_schema")); err != nil {
		return err
	}
	if err := jsonv2.MarshalEncode(enc, schema(f)); err != nil {
		return err
	}
	return enc.WriteToken(jsontext.EndObject)
}
