package privacyveil

import (
	"errors"
	"maps"
	"slices"
)

// ErrLeak is a body that still holds a detail its veil replaced.
var ErrLeak = errors.New("privacyveil: a veiled detail is still in the body")

type Leak struct{ Field string }

func (l *Leak) Error() string { return ErrLeak.Error() + " in " + l.Field }

func (l *Leak) Unwrap() error { return ErrLeak }

// why: a sender forwards these settings as written and the rewrite never scans them, so a check that read them refused
// a chat whose detail was also a setting, such as a year said and a max_tokens of 2000 (#3119, #3120).
var settingKeys = map[string]bool{
	"max_tokens": true, "max_completion_tokens": true, "max_output_tokens": true, "n": true, "seed": true,
	"temperature": true, "top_p": true, "top_k": true, "min_p": true, "frequency_penalty": true, "presence_penalty": true,
	"repetition_penalty": true, "logit_bias": true, "reasoning_effort": true, "parallel_tool_calls": true, "stream": true,
	"stream_options": true, "store": true, "pod_only": true, "provider": true, "prompt_cache_key": true, "cache_salt": true,
	"lane": true, "yields_slot": true, "cost_aware_handback": true,
}

// why: Gemini puts its settings in generationConfig (https://ai.google.dev/api/generate-content#generationconfig).
var generationSettingKeys = map[string]bool{
	"maxOutputTokens": true, "candidateCount": true, "seed": true, "temperature": true, "topP": true, "topK": true,
	"presencePenalty": true, "frequencyPenalty": true, "thinkingConfig": true,
}

// why: a refusal is logged, so it names only a field a sender writes, never a key the caller wrote (#3119, #3120).
var readFields = map[string]bool{
	"messages": true, "tools": true, "tool_choice": true, "response_format": true, "stop": true, "stop_sequences": true,
	"system": true, "input": true, "instructions": true, "contents": true, "systemInstruction": true, "toolConfig": true,
	"generationConfig": true, "output_config": true, "thinking": true, "reasoning": true,
}

const (
	HeldInBody  = "body"
	HeldInOther = "other"
)

// HoldsJSON reports whether body, decoded as JSON, still holds a detail the veil replaced: in a string or a number,
// but in an identifier or a media part, and in every key and value of a tool call's arguments, including arguments
// written as a string of JSON, whose escapes could hide a value. A body that is not JSON is read as text.
func (v *Veil) HoldsJSON(body []byte) (field string, held bool) {
	if v.Empty() {
		return "", false
	}
	root, ok := decodeJSON(body)
	if !ok {
		return HeldInBody, v.Holds(string(body))
	}
	fields, isObject := root.(map[string]any)
	if !isObject {
		return HeldInBody, v.holdsValue(root)
	}
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		if settingKeys[key] {
			continue
		}
		value := fields[key]
		if config, ok := value.(map[string]any); ok && key == "generationConfig" {
			value = withoutKeys(config, generationSettingKeys)
		}
		if v.holdsValue(map[string]any{key: value}) {
			return namedField(key), true
		}
	}
	return "", false
}

func (v *Veil) holdsValue(x any) bool {
	held := false
	var read func(string) string
	read = func(s string) string {
		held = held || v.Holds(s)
		if _, inner, ok := embeddedJSON(s); ok {
			walk(inner, asData, read, keepNumber(read))
		}
		return s
	}
	walk(x, asBody, read, keepNumber(read))
	return held
}

func withoutKeys(m map[string]any, drop map[string]bool) map[string]any {
	out := make(map[string]any, len(m))
	for k, x := range m {
		if !drop[k] {
			out[k] = x
		}
	}
	return out
}

func namedField(key string) string {
	if readFields[key] {
		return key
	}
	return HeldInOther
}

// Egress is a check for a body about to leave: ErrLeak when it holds a detail.
func (v *Veil) Egress(body []byte) error {
	if field, held := v.HoldsJSON(body); held {
		return &Leak{Field: field}
	}
	return nil
}
