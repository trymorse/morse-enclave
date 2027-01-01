package chat

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"

	"morse/backend/internal/apierr"
	"morse/backend/internal/dataurl"
	"morse/backend/internal/enum"
	"morse/backend/internal/strictjson"
)

type Request struct {
	Model        string
	Stream       bool
	IncludeUsage bool

	raw          []byte
	fields       map[string]json.RawMessage
	outputLimits []int
	effort       *string
	messages     func() ([]Message, error)
	summary      messageSummary
	hasNonASCII  bool
	sealedHex    int

	excludesReasoning bool
}

type LimitKeeping uint8

const (
	KeepsLimit LimitKeeping = iota
	IgnoresLimit
	// why: Phala's gateway keeps max_tokens on a plain call but generates past it when response_format asks for JSON
	// (alarm #3631).
	IgnoresLimitForJSON
)

type Call struct {
	*Request
	OutputLimit int
	RouteEffort string
	// Efforts are the efforts the route's model accepts, which every plaintext provider forwards Effort through.
	Efforts []string
	// Settings are the request fields an API key lets reach the host beside the ones every chat sends, such as
	// temperature; nil sends none.
	Settings  []string
	CacheKey  string
	CacheSalt string
	// why: a pod slot's pod changes with the signed pod list, so the worker sends a slot call only to the pod the relay
	// granted (podpins.Pod.ID); a slot the worker sees holding another pod, or draining, refuses before sending.
	Pod                                  string
	WaitOnPod, PreAdmit, CompressRequest bool
	Lane                                 string
	YieldsSlot                           bool
	CarryReasoning                       bool
	AdmitsE2EEV21                        bool
}

var (
	errMissingModel       = errors.New("chat: request has no model")
	ErrInvalidOutputLimit = errors.New("chat: max_tokens and max_completion_tokens must be positive JSON integers")
	errInvalidEffort      = strictjson.Invalid("reasoning_effort must be one of none, minimal, low, medium, high, xhigh, and max.")
	errLegacyFunctions    = strictjson.Invalid("functions and function_call are not supported. Send tools and tool_choice.")
)

var legacyToolFields = []string{"functions", "function_call"}

const (
	carryReasoningField = "carry_reasoning"
	reasoningStateField = "reasoning_state"
)

func ParseRequest(body io.Reader) (*Request, error) {
	raw, err := io.ReadAll(body)
	if err != nil {
		return nil, err
	}
	return ParseRequestBytes(raw)
}

func ParseRequestBytes(raw []byte) (*Request, error) {
	fields, summary, hasNonASCII, err := scanRequest(raw)
	if err != nil {
		return nil, err
	}
	req := &Request{raw: raw, fields: fields, summary: summary, hasNonASCII: hasNonASCII}
	req.messages = sync.OnceValues(req.parseMessages)
	if err := unmarshalField(fields, "model", &req.Model); err != nil {
		return nil, err
	}
	if req.Model == "" {
		if _, hasModels := fields["models"]; !hasModels {
			return nil, errMissingModel
		}
	}
	if err := unmarshalField(fields, "stream", &req.Stream); err != nil {
		return nil, err
	}
	var opts struct {
		IncludeUsage bool `json:"include_usage"`
	}
	if err := unmarshalField(fields, "stream_options", &opts); err != nil {
		return nil, err
	}
	req.IncludeUsage = opts.IncludeUsage
	if req.outputLimits, err = parseOutputLimits(fields); err != nil {
		return nil, err
	}
	if unmarshalField(fields, "reasoning_effort", &req.effort) != nil || req.effort != nil && !slices.Contains(EffortLadder, *req.effort) {
		return nil, errInvalidEffort
	}
	if err := req.readReasoning(); err != nil {
		return nil, err
	}
	for _, name := range legacyToolFields {
		if _, ok := fields[name]; ok {
			return nil, errLegacyFunctions
		}
	}
	return req, nil
}

var completionLimitFields = []string{"max_completion_tokens", "max_tokens"}

func parseOutputLimits(fields map[string]json.RawMessage) ([]int, error) {
	var limits []int
	for _, name := range completionLimitFields {
		raw, ok := fields[name]
		if !ok || string(raw) == "null" {
			continue
		}
		var n int
		if json.Unmarshal(raw, &n) != nil || n <= 0 {
			return nil, ErrInvalidOutputLimit
		}
		limits = append(limits, n)
	}
	return limits, nil
}

func unmarshalField(fields map[string]json.RawMessage, name string, into any) error {
	raw, ok := fields[name]
	if !ok {
		return nil
	}
	return json.Unmarshal(raw, into)
}

// ErrSealedBody answers every read of a request whose body is sealed whole.
var ErrSealedBody = errors.New("chat: the body is sealed whole, so the proxy can't read its messages")

// SealedBodyRequest is a request whose body is sealed whole (BodySealed): the clear headers name its model and
// output limit, and it streams, with usage the upstream counts outside the seal.
func SealedBodyRequest(raw []byte, model string, limit int) *Request {
	return &Request{Model: model, Stream: true, IncludeUsage: true, raw: raw, outputLimits: []int{limit}, messages: func() ([]Message, error) { return nil, ErrSealedBody }}
}

func (r *Request) Size() int { return len(r.raw) }

func (r *Request) ModelName() string { return r.Model }

func (r *Request) OutputLimits() []int { return r.outputLimits }

var ReasoningEfforts = []string{"minimal", "low", "medium", "high", "xhigh", "max"}

const NoEffort = "none"

var EffortLadder = append([]string{NoEffort}, ReasoningEfforts...)

// ForwardedEffort sends a requested effort as the lowest accepted effort at or above it, and one above every
// accepted effort as the highest accepted, so a model that tops out below max still reasons its hardest.
func ForwardedEffort(requested string, accepted []string) (string, bool) {
	at := slices.Index(EffortLadder, requested)
	if at < 0 {
		return "", false
	}
	for _, effort := range EffortLadder[at:] {
		if slices.Contains(accepted, effort) {
			return effort, true
		}
	}
	for _, effort := range slices.Backward(EffortLadder[:at]) {
		if slices.Contains(accepted, effort) {
			return effort, true
		}
	}
	return "", false
}

func (c Call) Effort() string {
	if c.effort != nil {
		return *c.effort
	}
	return c.RouteEffort
}

// ForwardedEffort is the effort the vendor is sent, or false when the call asks for none or the model takes none.
func (c Call) ForwardedEffort() (string, bool) { return ForwardedEffort(c.Effort(), c.Efforts) }

func (c Call) ReasoningRequested() bool { return slices.Contains(ReasoningEfforts, c.Effort()) }

// Reasoning is when a route's model reasons.
type Reasoning uint8

const (
	ReasonsWhenAsked  Reasoning = iota // at an effort the client names or the route defaults to
	ReasonsUnlessNone                  // at the vendor's default effort too, and only an effort of none stops it
	ReasonsAlways                      // whatever the request says
)

// Reasoned says whether a model that reasons at r reasoned on c.
func (c Call) Reasoned(r Reasoning) bool {
	switch r {
	case ReasonsAlways:
		return true
	case ReasonsUnlessNone:
		return c.Effort() != NoEffort
	}
	return c.ReasoningRequested()
}

func (r *Request) FieldNames() []string { return slices.Sorted(maps.Keys(r.fields)) }

func (r *Request) Verbatim() []byte { return r.raw }

func (r *Request) Field(name string) (json.RawMessage, bool) {
	raw, ok := r.fields[name]
	return raw, ok
}

func (r *Request) Decode(name string, into any) error { return unmarshalField(r.fields, name, into) }

// Stops is whether the request sets a stop string.
func (r *Request) Stops() bool {
	var stop any
	if r.Decode("stop", &stop) != nil {
		return false
	}
	switch s := stop.(type) {
	case string:
		return s != ""
	case []any:
		return len(s) > 0
	}
	return false
}

func (r *Request) EncodeOnly(keep []string, set map[string]json.RawMessage) []byte {
	fields := map[string]json.RawMessage{}
	for _, name := range keep {
		if value, ok := r.fields[name]; ok {
			fields[name] = value
		}
	}
	maps.Copy(fields, set)
	return encodeObject(fields)
}

func encodeObject(fields map[string]json.RawMessage) []byte {
	var out bytes.Buffer
	out.WriteByte('{')
	for i, name := range slices.Sorted(maps.Keys(fields)) {
		if i > 0 {
			out.WriteByte(',')
		}
		key, _ := json.Marshal(name)
		out.Write(key)
		out.WriteByte(':')
		out.Write(fields[name])
	}
	out.WriteByte('}')
	return out.Bytes()
}

func EncodeMessages(msgs []Message, keep func(role string) []string) json.RawMessage {
	var out bytes.Buffer
	out.WriteByte('[')
	for i, m := range msgs {
		if i > 0 {
			out.WriteByte(',')
		}
		fields := map[string]json.RawMessage{}
		for _, key := range keep(m.Role) {
			if value, ok := m.raw[key]; ok {
				fields[key] = value
			}
		}
		fields["role"], _ = json.Marshal(m.Role)
		out.Write(encodeObject(fields))
	}
	out.WriteByte(']')
	return out.Bytes()
}

type Message struct {
	Role  string
	raw   map[string]json.RawMessage
	parts []Part
}

type Part struct {
	Type   string
	Text   *string
	fields map[string]json.RawMessage
}

func (p Part) ImageURL() json.RawMessage { return p.fields["image_url"] }

func (m Message) Parts() []Part { return m.parts }

func (m Message) Text() (string, bool) {
	var joined strings.Builder
	for _, p := range m.parts {
		if p.Type != "text" || p.Text == nil {
			return "", false
		}
		joined.WriteString(*p.Text)
	}
	return joined.String(), true
}

func (m Message) textBesideImages() (string, bool) {
	var joined strings.Builder
	for _, p := range m.parts {
		if p.carriesFile() || !p.isText() && p.ImageURL() == nil {
			return "", false
		}
		if p.Text != nil {
			joined.WriteString(*p.Text)
		}
	}
	return joined.String(), true
}

func (p Part) isText() bool { return p.Text != nil && (p.Type == "text" || p.fields == nil) }

func (p Part) carriesFile() bool {
	return slices.ContainsFunc(attachmentKeys, func(key string) bool {
		_, ok := p.fields[key]
		return ok && key != "image_url"
	})
}

func (m Message) TextBytes() int {
	n := 0
	for _, p := range m.parts {
		if p.Text != nil {
			n += len(*p.Text)
		}
	}
	return n
}

func (m Message) Keys() []string { return slices.Sorted(maps.Keys(m.raw)) }

func (m Message) Raw(key string) json.RawMessage { return m.raw[key] }

var (
	errMalformedMessages = fmt.Errorf("%w: messages must be an array of objects with a string role", apierr.ErrMalformedRequest)
	ErrMessageRole       = fmt.Errorf("%w: every message needs a non-empty string role", apierr.ErrMalformedRequest)
)

var (
	mediaURLKeys   = []string{"image_url", "video_url", "audio_url", "file_url"}
	inlineFileKeys = []string{"file_data", "filename"}
	attachmentKeys = append(slices.Clone(mediaURLKeys), "file", "input_audio")
)

func (r *Request) Messages() ([]Message, error) { return r.messages() }

// PromptTexts is the prompt as countable text, or false when a message is not plain text
// or tools are in play, which the tokenizer cannot count the way the upstream does.
func (r *Request) PromptTexts() ([]string, bool) {
	if _, hasTools := r.fields["tools"]; hasTools {
		return nil, false
	}
	msgs, err := r.Messages()
	if err != nil {
		return nil, false
	}
	var texts []string
	for _, m := range msgs {
		if m.ToolCalls() != nil {
			return nil, false
		}
		text, ok := m.Text()
		if !ok {
			return nil, false
		}
		// why: replayed reasoning reaches the host and counts in its prompt_tokens, so a sample that left it out would learn it as overhead.
		if reasoning := m.ReplayedReasoning(); reasoning != "" {
			texts = append(texts, reasoning)
		}
		if text != "" {
			texts = append(texts, text)
		}
	}
	return texts, true
}

func (r *Request) RenderedPromptTexts() ([]string, int, bool) {
	msgs, err := r.Messages()
	if err != nil {
		return nil, 0, false
	}
	var texts []string
	if tools := r.fields["tools"]; len(tools) > 0 {
		texts = append(texts, string(tools))
	}
	for _, m := range msgs {
		text, ok := m.textBesideImages()
		if !ok {
			return nil, 0, false
		}
		if reasoning := m.ReplayedReasoning(); reasoning != "" {
			texts = append(texts, reasoning)
		}
		if calls := m.ToolCalls(); len(calls) > 0 {
			texts = append(texts, string(calls))
		}
		if text != "" {
			texts = append(texts, text)
		}
	}
	return texts, len(msgs), true
}

func (r *Request) CarriesReasoning() bool {
	var asked bool
	return unmarshalField(r.fields, carryReasoningField, &asked) == nil && asked
}

func (m Message) ReasoningState() string {
	var state string
	if m.Role != "assistant" || json.Unmarshal(m.raw[reasoningStateField], &state) != nil {
		return ""
	}
	return state
}

// why: DeepSeek named an assistant message's earlier thinking reasoning_content and OpenRouter named it reasoning, and
// clients replay either (https://api-docs.deepseek.com/guides/thinking_mode).
var reasoningKeys = []string{"reasoning_content", "reasoning"}

func ReplaysReasoning(key string) bool { return slices.Contains(reasoningKeys, key) }

func (m Message) ReplayedReasoning() string {
	for _, key := range reasoningKeys {
		if s := m.replayedReasoning(key); s != "" {
			return s
		}
	}
	return ""
}

func (m Message) replayedReasoning(key string) string {
	var s string
	if m.Role != "assistant" || json.Unmarshal(m.raw[key], &s) != nil {
		return ""
	}
	return s
}

func ReplayingReasoningAs(msgs []Message, keys []string) []Message {
	out := slices.Clone(msgs)
	for i, m := range out {
		reasoning := m.ReplayedReasoning()
		out[i].raw = maps.Clone(m.raw)
		for _, key := range reasoningKeys {
			delete(out[i].raw, key)
		}
		for _, key := range keys {
			if reasoning != "" {
				out[i].raw[key], _ = json.Marshal(reasoning)
			}
		}
	}
	return out
}

// why: a host writes the tool definitions and the response format's schema into the prompt, so both count with every
// message's text and the assistant's tool calls. An image, file, audio or video part counts nothing, whatever it
// carries inline, and neither does the JSON around the text.
func (r *Request) PromptTextBytes() (int, error) {
	n := len(r.fields["tools"]) + len(r.fields["response_format"])
	if r.summary.valid {
		return n + r.summary.promptTextBytes, nil
	}
	msgs, err := r.Messages()
	if err != nil {
		return 0, err
	}
	for _, m := range msgs {
		n += len(m.ToolCalls()) + m.TextBytes() + len(m.ReplayedReasoning())
	}
	return n, nil
}

func (r *Request) Attachments() (n, bytes int, err error) {
	if r.summary.valid {
		return r.summary.attachments, r.summary.attachmentBytes, nil
	}
	msgs, err := r.Messages()
	if err != nil {
		return 0, 0, err
	}
	for _, m := range msgs {
		for _, p := range m.parts {
			parts, size := p.attachment()
			n, bytes = n+parts, bytes+size
		}
	}
	return n, bytes, nil
}

func (r *Request) HasNonASCII() bool { return r.hasNonASCII }

func (r *Request) MessageCount() (int, error) {
	if r.summary.valid {
		return r.summary.count, nil
	}
	msgs, err := r.Messages()
	if err != nil {
		return 0, err
	}
	return len(msgs), nil
}

func (r *Request) LastUserTextBytes() (int, error) {
	if r.summary.valid {
		return r.summary.lastUserTextBytes, nil
	}
	msgs, err := r.Messages()
	if err != nil {
		return 0, err
	}
	for _, m := range slices.Backward(msgs) {
		if m.Role == "user" {
			return m.TextBytes(), nil
		}
	}
	return 0, nil
}

func (r *Request) HasImage() bool {
	if r.summary.valid {
		return r.summary.hasImage
	}
	msgs, err := r.Messages()
	if err != nil {
		return false
	}
	for _, m := range msgs {
		for _, p := range m.Parts() {
			if p.Type == "image_url" || p.ImageURL() != nil {
				return true
			}
		}
	}
	return false
}

func (r *Request) AllTextPartsCounted() bool {
	if r.summary.valid {
		return r.summary.allCounted
	}
	msgs, err := r.Messages()
	if err != nil {
		return false
	}
	for _, m := range msgs {
		for _, p := range m.Parts() {
			if p.Text == nil {
				return false
			}
		}
	}
	return true
}

func (r *Request) PlainTextMessageCount() (int, bool) {
	if _, hasTools := r.fields["tools"]; hasTools {
		return 0, false
	}
	if r.summary.valid {
		if !r.summary.allPlainText {
			return 0, false
		}
		return r.summary.count, true
	}
	msgs, err := r.Messages()
	if err != nil {
		return 0, false
	}
	for _, m := range msgs {
		if m.ToolCalls() != nil {
			return 0, false
		}
		if _, ok := m.Text(); !ok {
			return 0, false
		}
	}
	return len(msgs), true
}

func (r *Request) CouldLookSealed() bool {
	if r.summary.valid {
		return r.summary.couldLookSealed
	}
	return true
}

func (r *Request) OpeningDigest() ([32]byte, bool, bool) {
	if !r.summary.valid {
		return [32]byte{}, false, false
	}
	return r.summary.openingDigest, r.summary.hasOpeningDigest, true
}

func (p Part) attachment() (n, bytes int) {
	for _, key := range attachmentKeys {
		if ref, ok := p.fields[key]; ok {
			return 1, len(ref)
		}
	}
	return 0, 0
}

func (r *Request) parseMessages() ([]Message, error) {
	var raw []map[string]json.RawMessage
	if err := unmarshalField(r.fields, "messages", &raw); err != nil {
		return nil, errMalformedMessages
	}
	msgs := make([]Message, 0, len(raw))
	for _, m := range raw {
		var role string
		if err := json.Unmarshal(m["role"], &role); err != nil || role == "" {
			return nil, ErrMessageRole
		}
		parts, err := parseParts(m["content"])
		if err != nil {
			return nil, err
		}
		msg := Message{Role: role, raw: m, parts: parts}
		for _, part := range msg.parts {
			if err := part.checkInlineMedia(); err != nil {
				return nil, err
			}
		}
		msgs = append(msgs, msg)
	}
	return msgs, nil
}

func parseParts(content json.RawMessage) ([]Part, error) {
	if len(content) == 0 {
		return nil, nil
	}
	var text string
	if json.Unmarshal(content, &text) == nil {
		return []Part{{Type: "text", Text: &text}}, nil
	}
	var elements []json.RawMessage
	if json.Unmarshal(content, &elements) != nil {
		return nil, errMalformedMessages
	}
	parts := make([]Part, 0, len(elements))
	for _, raw := range elements {
		part, err := parsePart(raw)
		if err != nil {
			return nil, err
		}
		parts = append(parts, part)
	}
	return parts, nil
}

func parsePart(raw json.RawMessage) (Part, error) {
	var text *string
	if json.Unmarshal(raw, &text) == nil && text != nil {
		return Part{Text: text}, nil
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return Part{}, errMalformedMessages
	}
	part := Part{fields: fields}
	json.Unmarshal(fields["type"], &part.Type)
	json.Unmarshal(fields["text"], &part.Text)
	return part, nil
}

func (p Part) checkInlineMedia() error {
	for _, key := range mediaURLKeys {
		if ref, ok := p.fields[key]; ok && !inlineRef(ref) {
			return apierr.ErrRemoteMedia
		}
	}
	if file, ok := p.fields["file"]; ok && !isInlineFile(file) {
		return apierr.ErrRemoteMedia
	}
	return nil
}

func inlineRef(ref json.RawMessage) bool {
	if got, ok := mediaRefOf(ref); ok {
		return got == refData
	}
	_, err := dataurl.Parse(PartURL(ref))
	return !errors.Is(err, apierr.ErrRemoteMedia)
}

func PartURL(ref json.RawMessage) string {
	var url string
	if json.Unmarshal(ref, &url) == nil {
		return url
	}
	var fields map[string]json.RawMessage
	json.Unmarshal(ref, &fields)
	json.Unmarshal(fields["url"], &url)
	return url
}

func isInlineFile(raw json.RawMessage) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return false
	}
	for key := range fields {
		if !slices.Contains(inlineFileKeys, key) {
			return false
		}
	}
	if data, ok := fields["file_data"]; ok {
		var url string
		if json.Unmarshal(data, &url) != nil {
			return false
		}
		if _, err := dataurl.Parse(url); errors.Is(err, apierr.ErrRemoteMedia) {
			return false
		}
	}
	return true
}

func (m Message) ToolCalls() json.RawMessage {
	if m.Role != "assistant" {
		return nil
	}
	return m.raw["tool_calls"]
}

func (m Message) ToolCallID() json.RawMessage {
	if m.Role != "tool" {
		return nil
	}
	return m.raw["tool_call_id"]
}

func (m Message) String() string   { return fmt.Sprintf("chat.Message{role=%q}", m.Role) }
func (m Message) GoString() string { return m.String() }

func (r Request) String() string {
	return fmt.Sprintf("chat.Request{model=%q stream=%t include_usage=%t}", r.Model, r.Stream, r.IncludeUsage)
}

func (r Request) GoString() string { return r.String() }

func NewReplyID() string { return "chatcmpl-" + rand.Text() }

type Chunk struct {
	object []byte
}

func NewChunk(object []byte) Chunk { return Chunk{object: bytes.Clone(object)} }

func (c Chunk) WriteTo(w io.Writer) (int64, error) {
	n, err := w.Write(c.object)
	return int64(n), err
}

func (c Chunk) MarkUnanswered() Chunk { return c.AddToUsage("unanswered", []byte("true")) }

func (c Chunk) AddToUsage(field string, value []byte) Chunk {
	end, empty, ok := c.usageEnd()
	if !ok {
		return c
	}
	name, _ := json.Marshal(field)
	marker := slices.Concat([]byte(","), name, []byte(":"), value)
	if empty {
		marker = marker[1:]
	}
	c.object = slices.Concat(c.object[:end], marker, c.object[end:])
	return c
}

func (c Chunk) CarriesUsage() bool {
	_, _, ok := c.usageEnd()
	return ok
}

func (c Chunk) usageEnd() (end int, empty, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(c.object))
	if open, err := dec.Token(); err != nil || open != json.Delim('{') {
		return 0, false, false
	}
	for dec.More() {
		key, _ := dec.Token()
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return 0, false, false
		}
		if key != "usage" || len(value) < 2 || value[0] != '{' {
			continue
		}
		return int(dec.InputOffset()) - 1, string(bytes.TrimSpace(value[1:len(value)-1])) == "", true
	}
	return 0, false, false
}

// Ending is the chunk that ends choice 0 of c's reply with finish and says nothing more: c's id, object, created and
// model, as the stream's other chunks carry them, and no usage.
func (c Chunk) Ending(finish Finish) Chunk {
	var head struct {
		ID      string `json:"id"`
		Object  string `json:"object"`
		Created int64  `json:"created"`
		Model   string `json:"model"`
	}
	json.Unmarshal(c.object, &head)
	reason, _ := json.Marshal(finish.String())
	ending, _ := json.Marshal(struct {
		ID      string          `json:"id"`
		Object  string          `json:"object"`
		Created int64           `json:"created"`
		Model   string          `json:"model"`
		Choices json.RawMessage `json:"choices"`
	}{head.ID, head.Object, head.Created, head.Model, json.RawMessage(`[{"index":0,"delta":{},"finish_reason":` + string(reason) + `}]`)})
	return Chunk{object: ending}
}

type Finish uint8

const (
	FinishNone Finish = iota
	FinishStop
	FinishLength
	FinishToolCalls
	FinishContentFilter
)

var finishNames = enum.Names[Finish]{FinishNone: "none", FinishStop: "stop", FinishLength: "length", FinishToolCalls: "tool_calls", FinishContentFilter: "content_filter"}

func Finishes() []Finish { return finishNames.Values() }

func ParseFinish(name string) (Finish, bool) { return finishNames.Parse(name) }

func (f Finish) String() string { return finishNames.String(f) }

func (f Finish) MarshalText() ([]byte, error) { return finishNames.MarshalText(f) }

func (f *Finish) UnmarshalText(text []byte) error { return finishNames.UnmarshalText(f, text) }

type Delta struct {
	Content, Reasoning, ToolArguments string
	Refused, ToolCalled               bool
	Finish                            Finish
	Unreadable                        bool
}

func (d Delta) Answers() bool { return strings.TrimSpace(d.Content) != "" || d.Refused || d.ToolCalled }

func (d Delta) Reasons() bool { return d.Reasoning != "" }

func (d Delta) Shown() bool { return d.Answers() || d.Reasons() }

// Delivered does not trim the content: whitespace alone is not an answer, but the client still received it.
func (d Delta) Delivered() bool { return d.Content != "" || d.Refused || d.ToolCalled || d.Reasons() }

func (d Delta) VisibleBytes() int { return len(d.Content) + len(d.Reasoning) + len(d.ToolArguments) }

func (c Chunk) Delta() Delta { return deltaOf(c.object) }

type deltaView struct {
	Content          *string         `json:"content"`
	Refusal          json.RawMessage `json:"refusal"`
	ReasoningContent *string         `json:"reasoning_content"`
	Reasoning        *string         `json:"reasoning"`
	ToolCalls        []struct {
		Function struct {
			Arguments *string `json:"arguments"`
		} `json:"function"`
	} `json:"tool_calls"`
}

var noValue = []string{"", "null", `""`, "[]"}

func deltaOf(object []byte) Delta {
	var view struct {
		Choices []struct {
			Delta   *deltaView `json:"delta"`
			Message *deltaView `json:"message"`
			Finish  string     `json:"finish_reason"`
		} `json:"choices"`
	}
	if json.Unmarshal(object, &view) != nil {
		return Delta{Unreadable: true}
	}
	var d Delta
	text := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	for _, choice := range view.Choices {
		if finish, ok := finishNames.Parse(choice.Finish); ok {
			d.Finish = finish
		}
		for _, v := range []*deltaView{choice.Delta, choice.Message} {
			if v == nil {
				continue
			}
			d.Content += text(v.Content)
			d.Reasoning += cmp.Or(text(v.ReasoningContent), text(v.Reasoning))
			d.Refused = d.Refused || !slices.Contains(noValue, string(v.Refusal))
			d.ToolCalled = d.ToolCalled || len(v.ToolCalls) > 0
			for _, call := range v.ToolCalls {
				d.ToolArguments += text(call.Function.Arguments)
			}
		}
	}
	return d
}

func (c Chunk) String() string   { return fmt.Sprintf("chat.Chunk(%d bytes)", len(c.object)) }
func (c Chunk) GoString() string { return c.String() }

type Usage struct {
	PromptTokens           int
	CompletionTokens       int
	CachedPromptTokens     int
	CacheWritePromptTokens int
	ReasoningTokens        int
}

func (u Usage) Normalized() Usage {
	u.PromptTokens = max(u.PromptTokens, 0)
	u.CompletionTokens = max(u.CompletionTokens, 0)
	u.CachedPromptTokens = min(max(u.CachedPromptTokens, 0), u.PromptTokens)
	u.CacheWritePromptTokens = min(max(u.CacheWritePromptTokens, 0), u.PromptTokens-u.CachedPromptTokens)
	u.ReasoningTokens = min(max(u.ReasoningTokens, 0), u.CompletionTokens)
	return u
}

type Provider interface {
	Stream(ctx context.Context, c Call, emit func(Chunk) error) (Usage, error)
	Complete(ctx context.Context, c Call) (Chunk, Usage, error)
}

type Attestation struct {
	Report        json.RawMessage
	BindModel     string
	GPUVerdicts   json.RawMessage
	AMDCollateral *AMDCollateral
	// VendorPins names the vendor pin set the attesting enclave judged the report by. Nil when the attester is not an enclave worker.
	VendorPins *VendorPins
}

// VendorPins says which vendor pin set is active: the one compiled in, or a signed release of the pins repository.
type VendorPins struct {
	// Sequence is the release's, and 0 for the compiled-in set.
	Sequence uint64 `json:"sequence,omitempty"`
	// StatementSHA256 is the hex sha256 of the release's vendor statement, or "embedded".
	StatementSHA256 string `json:"statement_sha256"`
	// Document is the worker's attestation document whose nonce is verify.VendorPinsNonce of the caller's nonce and
	// this set, so a verifier can prove the attested image held it. Nil when the worker holds no sealing key.
	Document []byte `json:"document,omitempty"`
}

type Attester interface {
	Attest(ctx context.Context, nonce string) (Attestation, error)
}

type InvalidNonce struct{ Form string }

func (e *InvalidNonce) Error() string { return "chat: attestation nonce must be " + e.Form }
