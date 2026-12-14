// Package messages is the Anthropic Messages dialect (POST /v1/messages): it reads a Messages request as a Chat
// Completions body, and writes the reply as a Message, or as Anthropic's stream of named events, without state.
package messages

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"morse/backend/internal/apierr"
	"morse/backend/internal/chat"
	"morse/backend/internal/dialect"
)

var Dialect = dialect.Dialect{Decode: Decode, Envelope: Envelope}

var CountDialect = dialect.Dialect{Decode: DecodeCount, Envelope: Envelope}

// extraInputs are the fields Morse refuses in the words Anthropic refuses a field it does not take. Claude Code reads
// "context_management: Extra inputs are not permitted" to retry without context_management.
func (r request) extraInputs() []namedValue {
	return []namedValue{{"context_management", r.ContextManagement}, {"container", r.Container}, {"mcp_servers", r.MCPServers}}
}

type namedValue struct {
	name string
	raw  jsontext.Value
}

// why: Claude Code opens every session with context_management {"edits":[{"type":"clear_thinking_20251015",
// "keep":"all"}]} (2.1.325, 2026-11-23), which asks the server to clear nothing, as Morse does.
func clearsNothing(name string, raw json.RawMessage) bool {
	var management struct {
		Edits []struct {
			Type string          `json:"type"`
			Keep json.RawMessage `json:"keep"`
		} `json:"edits"`
	}
	exact := json.NewDecoder(bytes.NewReader(raw))
	exact.DisallowUnknownFields()
	if name != "context_management" || exact.Decode(&management) != nil {
		return false
	}
	for _, edit := range management.Edits {
		if !strings.HasPrefix(edit.Type, "clear_thinking_") || string(edit.Keep) != `"all"` {
			return false
		}
	}
	return true
}

func Decode(body []byte, known func(string) bool) (dialect.Decoded, error) {
	return decode(body, known, true)
}

func DecodeCount(body []byte, known func(string) bool) (dialect.Decoded, error) {
	return decode(body, known, false)
}

func decode(body []byte, known func(string) bool, limited bool) (dialect.Decoded, error) {
	var req request
	if _, err := dialect.ReadBody(body, req.member); err != nil {
		if errors.Is(err, dialect.ErrNotObject) {
			return dialect.Decoded{}, invalid("The request body must be a JSON object.")
		}
		return dialect.Decoded{}, err
	}
	if err := refuseFirst(req); err != nil {
		return dialect.Decoded{}, err
	}
	out := dialect.ChatBody{Settings: dialect.Settings{Stream: req.Stream, Provider: req.Provider, PrivacyVeil: req.PrivacyVeil, Model: modelOf(req.Model, known)}}
	if limited || !null(req.MaxTokens) {
		limit, err := maxTokens(req.MaxTokens)
		if err != nil {
			return dialect.Decoded{}, err
		}
		out.MaxCompletionTokens = limit
	}
	messages, err := conversation(req.System, req.Messages)
	if err != nil {
		return dialect.Decoded{}, err
	}
	out.Messages = messages
	if err := toolsOf(json.RawMessage(req.Tools), json.RawMessage(req.ToolChoice), &out); err != nil {
		return dialect.Decoded{}, err
	}
	showThinking, err := reasoningOf(json.RawMessage(req.Thinking), json.RawMessage(req.OutputConfig), &out)
	if err != nil {
		return dialect.Decoded{}, err
	}
	samplingOf(req, &out)
	chatBody, err := out.Marshal()
	if err != nil {
		return dialect.Decoded{}, err
	}
	model := req.Model
	return dialect.Decoded{Body: chatBody, Reply: func() dialect.Encoder { return newEncoder(model, showThinking) }}, nil
}

func refuseFirst(req request) error {
	for _, extra := range req.extraInputs() {
		if !null(extra.raw) && !clearsNothing(extra.name, json.RawMessage(extra.raw)) {
			return invalid(extra.name + ": Extra inputs are not permitted")
		}
	}
	if req.unfit != "" {
		return invalid("The request body does not match the Messages API: " + req.unfit + " is not " + kinds[req.unfit] + ".")
	}
	if req.Model == "" {
		return invalid("model: Field required")
	}
	return nil
}

var kinds = map[string]string{"model": "a string", "stream": "a boolean", "stop_sequences": "a list of strings", "temperature": "a number", "top_p": "a number"}

func invalid(message string) apierr.Error {
	return apierr.Invalid(400, "invalid_request_error", message)
}

func null(raw []byte) bool {
	raw = bytes.TrimSpace(raw)
	return len(raw) == 0 || string(raw) == "null"
}

var (
	anthropicDateSuffix    = regexp.MustCompile(`-\d{8}$`)
	anthropicVersionDashed = regexp.MustCompile(`-(\d+)-(\d+)$`)
)

func modelOf(name string, known func(string) bool) string {
	if known(name) || !strings.HasPrefix(name, "claude-") {
		return name
	}
	for _, id := range morseIDsOfAnthropicID(name) {
		if known(id) {
			return id
		}
	}
	return name
}

// morseIDsOfAnthropicID are the Morse ids Anthropic's id for a Claude model may name, most likely first:
// claude-opus-5-5-20261001 and claude-opus-5-5 both name anthropic/claude-opus-5.5.
func morseIDsOfAnthropicID(id string) []string {
	undated := anthropicDateSuffix.ReplaceAllString(id, "")
	return []string{"anthropic/" + anthropicVersionDashed.ReplaceAllString(undated, "-$1.$2"), "anthropic/" + undated}
}

func maxTokens(raw json.RawMessage) (int, error) {
	if null(raw) {
		return 0, invalid("max_tokens: Field required")
	}
	var n int
	if json.Unmarshal(raw, &n) != nil || n <= 0 {
		return 0, invalid("max_tokens: Input should be a positive integer")
	}
	return n, nil
}

type tool struct {
	Type        string          `json:"type"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
}

type toolChoice struct {
	Type                   string `json:"type"`
	Name                   string `json:"name"`
	DisableParallelToolUse bool   `json:"disable_parallel_tool_use"`
}

// toolsOf maps custom tools onto functions and refuses Anthropic's server tools, which run on Anthropic's side, in
// the words Anthropic refuses a tool type it does not know: Claude Code reads them to retry without the tool.
func toolsOf(rawTools, rawChoice json.RawMessage, out *dialect.ChatBody) error {
	if !null(rawTools) {
		functions, err := functionsOf(rawTools)
		if err != nil {
			return err
		}
		if len(functions) > 0 {
			out.Tools = functions
		}
	}
	if null(rawChoice) {
		return nil
	}
	return toolChoiceOf(rawChoice, out)
}

func functionsOf(rawTools json.RawMessage) ([]dialect.Tool, error) {
	var tools []tool
	if json.Unmarshal(rawTools, &tools) != nil {
		return nil, invalid("tools: Input should be a valid list of tools")
	}
	functions := make([]dialect.Tool, 0, len(tools))
	for i, t := range tools {
		if t.Type != "" && t.Type != "custom" {
			return nil, invalid(fmt.Sprintf("tools.%d: Input tag '%s' found using 'type' does not match any of the expected tags: 'custom'. Morse serves custom tools only, not Anthropic's server tools.", i, t.Type))
		}
		if t.Name == "" {
			return nil, invalid(fmt.Sprintf("tools.%d.name: Field required", i))
		}
		function := dialect.Function{Name: t.Name, Description: t.Description}
		if !null(t.InputSchema) {
			function.Parameters = jsontext.Value(t.InputSchema)
		}
		functions = append(functions, dialect.FunctionTool(function))
	}
	return functions, nil
}

func toolChoiceOf(rawChoice json.RawMessage, out *dialect.ChatBody) error {
	var choice toolChoice
	if json.Unmarshal(rawChoice, &choice) != nil {
		return invalid("tool_choice: Input should be an object")
	}
	switch choice.Type {
	case "auto":
		out.ToolChoice = dialect.ToolMode("auto")
	case "any":
		out.ToolChoice = dialect.ToolMode("required")
	case "none":
		out.ToolChoice = dialect.ToolMode("none")
	case "tool":
		if choice.Name == "" {
			return invalid("tool_choice.name: Field required")
		}
		out.ToolChoice = dialect.NamedFunction(choice.Name)
	default:
		return invalid(fmt.Sprintf("tool_choice: Input tag '%s' found using 'type' does not match any of the expected tags: 'auto', 'any', 'tool', 'none'", choice.Type))
	}
	if choice.DisableParallelToolUse && choice.Type != "none" {
		out.ParallelToolCalls = new(false)
	}
	return nil
}

type thinking struct {
	Type         string `json:"type"`
	BudgetTokens int    `json:"budget_tokens"`
}

type outputConfig struct {
	Effort string          `json:"effort"`
	Format json.RawMessage `json:"format"`
}

func reasoningOf(rawThinking, rawConfig json.RawMessage, out *dialect.ChatBody) (showThinking bool, err error) {
	var config outputConfig
	if !null(rawConfig) && json.Unmarshal(rawConfig, &config) != nil {
		return false, invalid("output_config: Input should be an object")
	}
	if !null(config.Format) {
		format, err := responseFormatOf(config.Format)
		if err != nil {
			return false, err
		}
		out.ResponseFormat = format
	}
	var t thinking
	if !null(rawThinking) && json.Unmarshal(rawThinking, &t) != nil {
		return false, invalid("thinking: Input should be an object")
	}
	if config.Effort != "" {
		if !slices.Contains(chat.EffortLadder, config.Effort) {
			return false, invalid(fmt.Sprintf("output_config.effort: Input should be one of %s", strings.Join(chat.ReasoningEfforts, ", ")))
		}
		out.ReasoningEffort = config.Effort
	}
	switch t.Type {
	case "":
		return false, nil
	case "disabled":
		if config.Effort == "" {
			out.ReasoningEffort = chat.NoEffort
		}
		return false, nil
	case "adaptive":
		return true, nil
	case "enabled":
		if config.Effort == "" {
			out.ReasoningEffort = chat.EffortOfBudget(t.BudgetTokens)
		}
		return true, nil
	}
	return false, invalid(fmt.Sprintf("thinking: Input tag '%s' found using 'type' does not match any of the expected tags: 'enabled', 'disabled', 'adaptive'", t.Type))
}

// why: Anthropic's json_schema format carries a schema and no name, and its reply always follows the schema, so the
// chat's response_format names it output and is strict. The route's response_formats gate it as they do a chat's.
func responseFormatOf(raw json.RawMessage) (dialect.ResponseFormat, error) {
	var format struct {
		Type   string          `json:"type"`
		Schema json.RawMessage `json:"schema"`
	}
	if json.Unmarshal(raw, &format) != nil {
		return nil, invalid("output_config.format: Input should be an object")
	}
	if format.Type != "json_schema" {
		return nil, invalid(fmt.Sprintf("output_config.format: Input tag '%s' found using 'type' does not match any of the expected tags: 'json_schema'", format.Type))
	}
	if null(format.Schema) {
		return nil, invalid("output_config.format.schema: Field required")
	}
	return dialect.JSONSchemaFormat{Name: "output", Schema: jsontext.Value(format.Schema), Strict: jsontext.Value("true")}, nil
}

// anthropicDefaultSampling is Anthropic's default temperature and top_p. Sending it would change nothing, yet an API key
// without forward_settings is refused any temperature or top_p it sends (openaicompat.SettingsOf).
const anthropicDefaultSampling = 1.0

func samplingOf(req request, out *dialect.ChatBody) {
	if !null(req.TopK) {
		out.TopK = req.TopK
	}
	if len(req.StopSequences) > 0 {
		out.Stop = req.StopSequences
	}
	if req.Temperature != nil && *req.Temperature != anthropicDefaultSampling {
		out.Temperature = req.Temperature
	}
	if req.TopP != nil && *req.TopP != anthropicDefaultSampling {
		out.TopP = req.TopP
	}
}
