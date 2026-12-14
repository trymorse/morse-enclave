// Package responses is the OpenAI Responses dialect (POST /v1/responses): it reads a Responses request as a Chat
// Completions body, and writes the reply as a Response, or as OpenAI's stream of response events, without state.
// Morse keeps no response, so a request that leans on a stored one is refused.
package responses

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"slices"
	"strings"

	"morse/backend/internal/apierr"
	"morse/backend/internal/chat"
	"morse/backend/internal/dialect"
)

// Dialect leaves Envelope nil: a Responses client reads refusals in the OpenAI envelope the relay and the worker
// already write.
var Dialect = dialect.Dialect{Decode: Decode}

func Decode(body []byte, _ func(string) bool) (dialect.Decoded, error) {
	var req request
	if _, err := dialect.ReadBody(body, req.member); err != nil {
		if errors.Is(err, dialect.ErrNotObject) {
			return dialect.Decoded{}, invalid("", "The request body must be a JSON object.")
		}
		return dialect.Decoded{}, err
	}
	if err := refuseState(req); err != nil {
		return dialect.Decoded{}, err
	}
	if req.unfit != "" {
		return dialect.Decoded{}, invalid("", "The request body does not match the Responses API: "+req.unfit+" is not "+kinds[req.unfit]+".")
	}
	if req.Model == "" {
		return dialect.Decoded{}, invalid("model", "Missing required parameter: 'model'.")
	}
	out := dialect.ChatBody{Settings: dialect.Settings{Stream: req.Stream, Model: req.Model, Provider: req.Provider, PrivacyVeil: req.PrivacyVeil}}
	if !null(req.MaxOutputTokens) {
		var n int
		if json.Unmarshal(req.MaxOutputTokens, &n) != nil || n <= 0 {
			return dialect.Decoded{}, invalid("max_output_tokens", "max_output_tokens must be a positive integer.")
		}
		out.MaxCompletionTokens = n
	}
	messages, err := conversationOf(req.Instructions, req.Input)
	if err != nil {
		return dialect.Decoded{}, err
	}
	out.Messages = messages
	t, err := toolsOf(req.Tools, req.ToolChoice, &out)
	if err != nil {
		return dialect.Decoded{}, err
	}
	out.ParallelToolCalls = req.ParallelToolCalls
	r, err := reasoningOf(req.Reasoning, &out)
	if err != nil {
		return dialect.Decoded{}, err
	}
	format, err := responseFormatOf(req.Text, &out)
	if err != nil {
		return dialect.Decoded{}, err
	}
	samplingOf(req, &out)
	chatBody, err := out.Marshal()
	if err != nil {
		return dialect.Decoded{}, err
	}
	echo := echoOf(req, t, r, format)
	return dialect.Decoded{Body: chatBody, Reply: func() dialect.Encoder { return newEncoder(echo) }}, nil
}

var kinds = map[string]string{"model": "a string", "stream": "a boolean", "parallel_tool_calls": "a boolean", "temperature": "a number", "top_p": "a number"}

func invalid(param, message string) apierr.Error {
	return apierr.InvalidParameter(message).Naming(param)
}

func unsupported(param, message string) apierr.Error {
	return apierr.Invalid(400, "unsupported_parameter", message).Naming(param)
}

func null(raw []byte) bool {
	raw = bytes.TrimSpace(raw)
	return len(raw) == 0 || string(raw) == "null"
}

func refuseState(req request) error {
	if err := refuseStateful(req); err != nil {
		return err
	}
	var on bool
	if raw := req.Store; !null(raw) {
		if json.Unmarshal(raw, &on) != nil {
			return invalid("store", "store must be a boolean.")
		}
		if on {
			return unsupported("store", "store: true is not supported: Morse keeps no responses. Send store: false, or leave it out.")
		}
	}
	if raw := req.Background; !null(raw) {
		if json.Unmarshal(raw, &on) != nil {
			return invalid("background", "background must be a boolean.")
		}
		if on {
			return unsupported("background", "background: true is not supported: Morse keeps no responses to poll. Send the request without background, and stream it if it runs long.")
		}
	}
	var truncation string
	if raw := req.Truncation; !null(raw) && (json.Unmarshal(raw, &truncation) != nil || truncation != "disabled") {
		return unsupported("truncation", `truncation is supported only as "disabled": Morse does not cut a conversation to fit.`)
	}
	return nil
}

func refuseStateful(req request) error {
	for _, field := range []struct {
		name string
		raw  json.RawMessage
	}{{"previous_response_id", req.PreviousResponseID}, {"conversation", req.Conversation}, {"prompt", req.Prompt}, {"context_management", req.ContextManagement}} {
		if !null(field.raw) {
			return unsupported(field.name, fmt.Sprintf("%s is not supported: Morse keeps no responses or conversations. Send the whole conversation in input, with store false or absent.", field.name))
		}
	}
	return nil
}

type tools struct {
	echo       []json.RawMessage
	choice     json.RawMessage
	custom     map[string]bool
	namespaced map[string]qualified
}

type qualified struct{ namespace, name string }

// Chat Completions takes a function name of a-z, A-Z, 0-9, _ and - only, so the separator is two underscores.
func (q qualified) flat() string { return q.namespace + "__" + q.name }

type tool struct {
	Type        string            `json:"type"`
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Parameters  json.RawMessage   `json:"parameters"`
	Strict      json.RawMessage   `json:"strict"`
	Tools       []json.RawMessage `json:"tools"`
	Format      struct {
		Type       string `json:"type"`
		Syntax     string `json:"syntax"`
		Definition string `json:"definition"`
	} `json:"format"`
}

// description tells the model a custom tool's grammar in words, since Morse sends no host a grammar to decode by.
func (def tool) description() string {
	if def.Type != "custom" || def.Format.Type != "grammar" || def.Format.Definition == "" {
		return def.Description
	}
	grammar := fmt.Sprintf("The input must follow this %s grammar:\n%s", def.Format.Syntax, def.Format.Definition)
	if def.Description == "" {
		return grammar
	}
	return def.Description + "\n\n" + grammar
}

var customParameters = jsontext.Value(`{"type":"object","properties":{"input":{"type":"string","description":"The tool's whole input, as freeform text."}},"required":["input"],"additionalProperties":false}`)

func (t *tools) functions(raw json.RawMessage, at, namespace string) ([]dialect.Tool, error) {
	var def tool
	if json.Unmarshal(raw, &def) != nil {
		return nil, invalid(at, "Each tool must be an object with a type.")
	}
	switch {
	case def.Type == "namespace" && namespace == "":
		return t.namespace(def, at)
	case def.Type == "function", def.Type == "custom" && namespace == "":
	case def.Type == "":
		return nil, invalid(at+".type", "Missing required parameter: 'tools[].type'.")
	case namespace != "":
		return nil, unsupported(at+".type", fmt.Sprintf("A %s tool in a namespace is not supported: Morse takes function tools in a namespace.", def.Type))
	default:
		return nil, unsupported(at+".type", fmt.Sprintf("The %s tool is not supported: Morse serves function, custom, and namespace tools only, not OpenAI's built-in tools. Send the request without it.", def.Type))
	}
	if def.Name == "" {
		return nil, invalid(at+".name", "Missing required parameter: 'tools[].name'.")
	}
	name := def.Name
	if namespace != "" {
		q := qualified{namespace: namespace, name: def.Name}
		name = q.flat()
		t.namespaced[name] = q
	}
	function := dialect.Function{Name: name, Description: def.description()}
	switch {
	case def.Type == "custom":
		t.custom[name] = true
		function.Parameters = customParameters
	case !null(def.Parameters):
		function.Parameters = jsontext.Value(def.Parameters)
	}
	if def.Type == "function" && !null(def.Strict) {
		function.Strict = jsontext.Value(def.Strict)
	}
	return []dialect.Tool{dialect.FunctionTool(function)}, nil
}

func (t *tools) namespace(def tool, at string) ([]dialect.Tool, error) {
	if def.Name == "" {
		return nil, invalid(at+".name", "Missing required parameter: 'tools[].name'.")
	}
	var functions []dialect.Tool
	for i, raw := range def.Tools {
		fs, err := t.functions(raw, fmt.Sprintf("%s.tools[%d]", at, i), def.Name)
		if err != nil {
			return nil, err
		}
		functions = append(functions, fs...)
	}
	return functions, nil
}

func toolsOf(rawTools, rawChoice json.RawMessage, out *dialect.ChatBody) (tools, error) {
	t := tools{custom: map[string]bool{}, namespaced: map[string]qualified{}, choice: rawChoice}
	if !null(rawTools) {
		var list []json.RawMessage
		if json.Unmarshal(rawTools, &list) != nil {
			return t, invalid("tools", "tools must be an array of tools.")
		}
		var functions []dialect.Tool
		for i, raw := range list {
			fs, err := t.functions(raw, fmt.Sprintf("tools[%d]", i), "")
			if err != nil {
				return t, err
			}
			functions = append(functions, fs...)
			t.echo = append(t.echo, raw)
		}
		if len(functions) > 0 {
			out.Tools = functions
		}
	}
	if null(rawChoice) {
		return t, nil
	}
	return t, toolChoiceOf(rawChoice, out)
}

func toolChoiceOf(rawChoice json.RawMessage, out *dialect.ChatBody) error {
	var mode string
	if json.Unmarshal(rawChoice, &mode) == nil {
		if !slices.Contains([]string{"auto", "none", "required"}, mode) {
			return invalid("tool_choice", `tool_choice must be "auto", "none", "required", or a function or custom tool by name.`)
		}
		out.ToolChoice = dialect.ToolMode(mode)
		return nil
	}
	var named struct{ Type, Name, Namespace string }
	if json.Unmarshal(rawChoice, &named) != nil {
		return invalid("tool_choice", "tool_choice must be a string or an object with a type.")
	}
	switch named.Type {
	case "function", "custom":
		if named.Name == "" {
			return invalid("tool_choice.name", "Missing required parameter: 'tool_choice.name'.")
		}
		name := named.Name
		if named.Namespace != "" {
			name = qualified{namespace: named.Namespace, name: named.Name}.flat()
		}
		out.ToolChoice = dialect.NamedFunction(name)
	default:
		return unsupported("tool_choice", fmt.Sprintf("A tool_choice of type %s is not supported: Morse takes \"auto\", \"none\", \"required\", or a function or custom tool by name.", named.Type))
	}
	return nil
}

type reasoning struct {
	Effort          *string `json:"effort"`
	Summary         *string `json:"summary"`
	GenerateSummary *string `json:"generate_summary"`
}

func (r reasoning) summarized() bool {
	return r.Summary != nil && *r.Summary != "none" || r.GenerateSummary != nil && *r.GenerateSummary != "none"
}

func reasoningOf(raw json.RawMessage, out *dialect.ChatBody) (reasoning, error) {
	var r reasoning
	if null(raw) {
		return r, nil
	}
	if json.Unmarshal(raw, &r) != nil {
		return r, invalid("reasoning", "reasoning must be an object.")
	}
	if r.Effort != nil {
		if !slices.Contains(chat.EffortLadder, *r.Effort) {
			return r, invalid("reasoning.effort", fmt.Sprintf("reasoning.effort must be one of %s.", strings.Join(chat.EffortLadder, ", ")))
		}
		out.ReasoningEffort = *r.Effort
	}
	return r, nil
}

var textFormat = json.RawMessage(`{"type":"text"}`)

type format struct {
	Type        string          `json:"type"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Schema      json.RawMessage `json:"schema"`
	Strict      json.RawMessage `json:"strict"`
}

func (f format) responseFormat() (dialect.ResponseFormat, error) {
	switch f.Type {
	case "json_object":
		return dialect.JSONObjectFormat{}, nil
	case "json_schema":
	default:
		return nil, unsupported("text.format", fmt.Sprintf("A text.format of type %s is not supported: Morse takes text, json_object, and json_schema.", f.Type))
	}
	if f.Name == "" {
		return nil, invalid("text.format.name", "Missing required parameter: 'text.format.name'.")
	}
	if null(f.Schema) {
		return nil, invalid("text.format.schema", "Missing required parameter: 'text.format.schema'.")
	}
	schema := dialect.JSONSchemaFormat{Name: f.Name, Description: f.Description, Schema: jsontext.Value(f.Schema)}
	if !null(f.Strict) {
		schema.Strict = jsontext.Value(f.Strict)
	}
	return schema, nil
}

func responseFormatOf(raw json.RawMessage, out *dialect.ChatBody) (json.RawMessage, error) {
	if null(raw) {
		return textFormat, nil
	}
	var text struct {
		Format json.RawMessage `json:"format"`
	}
	if json.Unmarshal(raw, &text) != nil {
		return nil, invalid("text", "text must be an object.")
	}
	if null(text.Format) {
		return textFormat, nil
	}
	var f format
	if json.Unmarshal(text.Format, &f) != nil || f.Type == "" {
		return nil, invalid("text.format", "text.format must be an object with a type.")
	}
	if f.Type == "text" {
		return textFormat, nil
	}
	responseFormat, err := f.responseFormat()
	if err != nil {
		return nil, err
	}
	out.ResponseFormat = responseFormat
	return text.Format, nil
}

const openAIDefaultSampling = 1.0

func samplingOf(req request, out *dialect.ChatBody) {
	if req.Temperature != nil && *req.Temperature != openAIDefaultSampling {
		out.Temperature = req.Temperature
	}
	if req.TopP != nil && *req.TopP != openAIDefaultSampling {
		out.TopP = req.TopP
	}
}
