package messages

import (
	"encoding/json/jsontext"

	"morse/backend/internal/dialect"
)

type request struct {
	Model             string
	MaxTokens         jsontext.Value
	Messages          turns
	System            content
	Tools             jsontext.Value
	ToolChoice        jsontext.Value
	Stream            bool
	Thinking          jsontext.Value
	OutputConfig      jsontext.Value
	StopSequences     []string
	Temperature       *float64
	TopP              *float64
	TopK              jsontext.Value
	ContextManagement jsontext.Value
	Container         jsontext.Value
	MCPServers        jsontext.Value
	Provider          jsontext.Value
	PrivacyVeil       jsontext.Value
	unfit             string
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
	case "messages":
		t, err := readTurns(dec)
		r.Messages = t
		return true, err
	case "system":
		c, err := readContent(dec)
		r.System = c
		return true, err
	case "stop_sequences":
		return dialect.List(dec, func(dec *jsontext.Decoder) (bool, error) {
			var s string
			fit, err := dialect.String(dec, &s)
			r.StopSequences = append(r.StopSequences, s)
			return fit, err
		})
	case "temperature":
		return dialect.Number(dec, &r.Temperature)
	case "top_p":
		return dialect.Number(dec, &r.TopP)
	}
	if into := r.raw(name); into != nil {
		return dialect.Raw(dec, into)
	}
	return true, dec.SkipValue()
}

func (r *request) raw(name string) *jsontext.Value {
	switch name {
	case "max_tokens":
		return &r.MaxTokens
	case "tools":
		return &r.Tools
	case "tool_choice":
		return &r.ToolChoice
	case "thinking":
		return &r.Thinking
	case "output_config":
		return &r.OutputConfig
	case "top_k":
		return &r.TopK
	case "context_management":
		return &r.ContextManagement
	case "container":
		return &r.Container
	case "mcp_servers":
		return &r.MCPServers
	case "provider":
		return &r.Provider
	case "privacy_veil":
		return &r.PrivacyVeil
	}
	return nil
}

//sumtype:decl
type turns interface{ isTurns() }

type turnList []message

type unfitTurns struct{}

func (turnList) isTurns()   {}
func (unfitTurns) isTurns() {}

type message struct {
	Role    string
	Content content
}

func readTurns(dec *jsontext.Decoder) (turns, error) {
	if dec.PeekKind() == 'n' {
		_, err := dec.ReadToken()
		return nil, err
	}
	list := turnList{}
	fit, err := dialect.List(dec, func(dec *jsontext.Decoder) (bool, error) {
		var m message
		fit, err := dialect.Object(dec, func(dec *jsontext.Decoder, name string) (bool, error) {
			switch name {
			case "role":
				return dialect.String(dec, &m.Role)
			case "content":
				c, err := readContent(dec)
				m.Content = c
				return true, err
			}
			return true, dec.SkipValue()
		})
		list = append(list, m)
		return fit, err
	})
	if !fit {
		return unfitTurns{}, err
	}
	return list, err
}

//sumtype:decl
type content interface{ isContent() }

type textContent struct{ text dialect.Text }

type blockContent []block

type unfitContent struct{}

func (textContent) isContent()  {}
func (blockContent) isContent() {}
func (unfitContent) isContent() {}

func readContent(dec *jsontext.Decoder) (content, error) {
	kind := dec.PeekKind()
	if kind == 'n' {
		_, err := dec.ReadToken()
		return nil, err
	}
	if kind == '"' {
		var t dialect.Text
		_, err := dialect.ReadText(dec, &t)
		return textContent{t}, err
	}
	if kind == '[' {
		blocks := blockContent{}
		fit, err := dialect.List(dec, func(dec *jsontext.Decoder) (bool, error) {
			var b block
			fit, err := dialect.Object(dec, b.member)
			blocks = append(blocks, b)
			return fit, err
		})
		if !fit {
			return unfitContent{}, err
		}
		return blocks, err
	}
	return unfitContent{}, dec.SkipValue()
}

type block struct {
	Type      string
	Text      *dialect.Text
	Thinking  string
	Source    source
	ID        string
	Name      string
	Input     jsontext.Value
	ToolUseID string
	Content   content
	IsError   bool
}

func (b *block) member(dec *jsontext.Decoder, name string) (bool, error) {
	switch name {
	case "type":
		return dialect.String(dec, &b.Type)
	case "text":
		return dialect.ReadOptionalText(dec, &b.Text)
	case "thinking":
		return dialect.String(dec, &b.Thinking)
	case "id":
		return dialect.String(dec, &b.ID)
	case "name":
		return dialect.String(dec, &b.Name)
	case "tool_use_id":
		return dialect.String(dec, &b.ToolUseID)
	case "is_error":
		return dialect.Bool(dec, &b.IsError)
	case "input":
		return dialect.Raw(dec, &b.Input)
	case "source":
		s, err := readSource(dec)
		b.Source = s
		return true, err
	case "content":
		c, err := readContent(dec)
		b.Content = c
		return true, err
	}
	return true, dec.SkipValue()
}

//sumtype:decl
type source interface{ isSource() }

type imageSource struct {
	Type      string
	MediaType string
	Data      string
}

type unfitSource struct{}

func (imageSource) isSource() {}
func (unfitSource) isSource() {}

func readSource(dec *jsontext.Decoder) (source, error) {
	if dec.PeekKind() == 'n' {
		_, err := dec.ReadToken()
		return nil, err
	}
	var s imageSource
	fit, err := dialect.Object(dec, func(dec *jsontext.Decoder, name string) (bool, error) {
		switch name {
		case "type":
			return dialect.String(dec, &s.Type)
		case "media_type":
			return dialect.String(dec, &s.MediaType)
		case "data":
			return dialect.String(dec, &s.Data)
		}
		return true, dec.SkipValue()
	})
	if !fit {
		return unfitSource{}, err
	}
	return s, err
}
