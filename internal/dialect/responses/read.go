package responses

import (
	"encoding/json"
	"encoding/json/jsontext"

	"morse/backend/internal/dialect"
)

type request struct {
	Model              string
	Input              input
	Instructions       json.RawMessage
	Stream             bool
	MaxOutputTokens    json.RawMessage
	Tools              json.RawMessage
	ToolChoice         json.RawMessage
	ParallelToolCalls  *bool
	Reasoning          json.RawMessage
	Text               json.RawMessage
	Temperature        *float64
	TopP               *float64
	Metadata           json.RawMessage
	PreviousResponseID json.RawMessage
	Conversation       json.RawMessage
	Prompt             json.RawMessage
	ContextManagement  json.RawMessage
	Store              json.RawMessage
	Background         json.RawMessage
	Truncation         json.RawMessage
	Provider           jsontext.Value
	PrivacyVeil        jsontext.Value
	unfit              string
}

func (r *request) member(dec *jsontext.Decoder, name string) (bool, error) {
	fit, err := r.field(dec, name)
	if !fit && r.unfit == "" {
		r.unfit = name
	}
	return true, err
}

func (r *request) field(dec *jsontext.Decoder, name string) (bool, error) {
	switch name {
	case "model":
		return dialect.String(dec, &r.Model)
	case "stream":
		return dialect.Bool(dec, &r.Stream)
	case "input":
		in, err := readInput(dec)
		r.Input = in
		return true, err
	case "parallel_tool_calls":
		return optionalBool(dec, &r.ParallelToolCalls)
	case "temperature":
		return dialect.Number(dec, &r.Temperature)
	case "top_p":
		return dialect.Number(dec, &r.TopP)
	case "provider":
		return dialect.Raw(dec, &r.Provider)
	case "privacy_veil":
		return dialect.Raw(dec, &r.PrivacyVeil)
	}
	if into := r.raw(name); into != nil {
		var v jsontext.Value
		fit, err := dialect.Raw(dec, &v)
		*into = json.RawMessage(v)
		return fit, err
	}
	return true, dec.SkipValue()
}

func (r *request) raw(name string) *json.RawMessage {
	switch name {
	case "instructions":
		return &r.Instructions
	case "max_output_tokens":
		return &r.MaxOutputTokens
	case "tools":
		return &r.Tools
	case "tool_choice":
		return &r.ToolChoice
	case "reasoning":
		return &r.Reasoning
	case "text":
		return &r.Text
	case "metadata":
		return &r.Metadata
	case "previous_response_id":
		return &r.PreviousResponseID
	case "conversation":
		return &r.Conversation
	case "prompt":
		return &r.Prompt
	case "context_management":
		return &r.ContextManagement
	case "store":
		return &r.Store
	case "background":
		return &r.Background
	case "truncation":
		return &r.Truncation
	}
	return nil
}

func optionalBool(dec *jsontext.Decoder, into **bool) (bool, error) {
	if dec.PeekKind() == 'n' {
		_, err := dec.ReadToken()
		*into = nil
		return true, err
	}
	var b bool
	fit, err := dialect.Bool(dec, &b)
	if fit {
		*into = &b
	}
	return fit, err
}

//sumtype:decl
type input interface{ isInput() }

type textInput struct{ text dialect.Text }

type itemsInput []item

type unfitInput struct{}

func (textInput) isInput()  {}
func (itemsInput) isInput() {}
func (unfitInput) isInput() {}

func readInput(dec *jsontext.Decoder) (input, error) {
	kind := dec.PeekKind()
	if kind == 'n' {
		_, err := dec.ReadToken()
		return nil, err
	}
	if kind == '"' {
		var t dialect.Text
		_, err := dialect.ReadText(dec, &t)
		return textInput{t}, err
	}
	items := itemsInput{}
	fit, err := dialect.List(dec, func(dec *jsontext.Decoder) (bool, error) {
		var it item
		fit, err := dialect.Object(dec, it.member)
		items = append(items, it)
		return fit, err
	})
	if !fit {
		return unfitInput{}, err
	}
	return items, err
}

type item struct {
	Type      string
	Role      string
	Content   parts
	CallID    string
	Name      string
	Namespace string
	Arguments *dialect.Text
	Input     *string
	Output    parts
	Summary   []contentPart
}

func (it *item) member(dec *jsontext.Decoder, name string) (bool, error) {
	switch name {
	case "type":
		return dialect.String(dec, &it.Type)
	case "role":
		return dialect.String(dec, &it.Role)
	case "call_id":
		return dialect.String(dec, &it.CallID)
	case "name":
		return dialect.String(dec, &it.Name)
	case "namespace":
		return dialect.String(dec, &it.Namespace)
	case "arguments":
		return dialect.ReadOptionalText(dec, &it.Arguments)
	case "input":
		return dialect.OptionalString(dec, &it.Input)
	case "content":
		p, err := readParts(dec)
		it.Content = p
		return true, err
	case "output":
		p, err := readParts(dec)
		it.Output = p
		return true, err
	case "summary":
		summary, fit, err := partList(dec)
		it.Summary = summary
		return fit, err
	}
	return true, dec.SkipValue()
}

// why: unfitParts keeps the parts read before the fault, as encoding/json kept them.
//
//sumtype:decl
type parts interface{ isParts() }

type textParts struct{ text dialect.Text }

type partsList []contentPart

type unfitParts []contentPart

func (textParts) isParts()  {}
func (partsList) isParts()  {}
func (unfitParts) isParts() {}

func readParts(dec *jsontext.Decoder) (parts, error) {
	kind := dec.PeekKind()
	if kind == 'n' {
		_, err := dec.ReadToken()
		return nil, err
	}
	if kind == '"' {
		var t dialect.Text
		_, err := dialect.ReadText(dec, &t)
		return textParts{t}, err
	}
	list, fit, err := partList(dec)
	if !fit {
		return unfitParts(list), err
	}
	return partsList(list), err
}

func partList(dec *jsontext.Decoder) ([]contentPart, bool, error) {
	var list []contentPart
	if dec.PeekKind() == '[' {
		list = []contentPart{}
	}
	fit, err := dialect.List(dec, func(dec *jsontext.Decoder) (bool, error) {
		var p contentPart
		fit, err := dialect.Object(dec, p.member)
		list = append(list, p)
		return fit, err
	})
	return list, fit, err
}

type contentPart struct {
	Type     string
	Text     *dialect.Text
	Refusal  *dialect.Text
	ImageURL string
	FileID   string
	Detail   string
}

func (p *contentPart) member(dec *jsontext.Decoder, name string) (bool, error) {
	switch name {
	case "type":
		return dialect.String(dec, &p.Type)
	case "text":
		return dialect.ReadOptionalText(dec, &p.Text)
	case "refusal":
		return dialect.ReadOptionalText(dec, &p.Refusal)
	case "image_url":
		return dialect.String(dec, &p.ImageURL)
	case "file_id":
		return dialect.String(dec, &p.FileID)
	case "detail":
		return dialect.String(dec, &p.Detail)
	}
	return true, dec.SkipValue()
}
