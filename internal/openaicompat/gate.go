package openaicompat

import (
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"

	"morse/backend/internal/chat"
	"morse/backend/internal/sse"
	"morse/backend/internal/strictjson"
)

var textFields = map[string]bool{"content": true, "reasoning": true, "reasoning_content": true, "refusal": true, "tool_calls": true, "function_call": true, "audio": true}

var replyFields = map[string]bool{"id": true, "object": true, "created": true, "model": true, "choices": true, "usage": true, "system_fingerprint": true, "error": true}

var choiceFields = map[string]bool{"index": true, "finish_reason": true, "delta": true, "message": true, "logprobs": true}

// stopTokenFields name the token that ended a choice. SGLang and vLLM write its id there, a
// number that carries no text, and a matched stop string otherwise.
var stopTokenFields = map[string]bool{"matched_stop": true, "stop_reason": true}

var loggableFieldName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

func unknownFieldsOf(data []byte, params chat.E2EE) (unknown []string, sealed bool) {
	isCiphertext := params.IsCiphertext
	var reply map[string]json.RawMessage
	if strictjson.UniqueKeys(data) != nil || json.Unmarshal(data, &reply) != nil {
		return nil, false
	}
	var choices []map[string]json.RawMessage
	if raw, ok := reply["choices"]; ok && json.Unmarshal(raw, &choices) != nil {
		return nil, false
	}
	macs := macOf(params)
	if !macs(reply) {
		return nil, false
	}
	if unknown, sealed = unknownOf(reply, replyFields, nil); !sealed {
		return nil, false
	}
	for _, choice := range choices {
		if unknown, sealed = unknownOf(choice, choiceFields, unknown); !sealed {
			return nil, false
		}
		if logprobs, ok := choice["logprobs"]; ok && string(logprobs) != "null" {
			return nil, false
		}
		for _, part := range [...]string{"delta", "message"} {
			var fields map[string]json.RawMessage
			if raw, ok := choice[part]; ok && json.Unmarshal(raw, &fields) != nil {
				return nil, false
			}
			for key, value := range fields {
				switch {
				case key == "role" && string(value) == `"assistant"`, isEmpty(value), textFields[key] && isCiphertext(value):
				case key == "tool_calls" && params.SealsTools() && sealedCalls(value, isCiphertext):
				case key == "role" || textFields[key] || !loggableFieldName.MatchString(key) || value[0] == '"':
					return nil, false
				default:
					unknown = append(unknown, key)
				}
			}
		}
	}
	return unknown, true
}

const macField = "e2ee_mac"

// why: only the client holds the key of a verbatim reply's 2.1 e2ee_mac, so this gate checks its shape alone. A reply
// the relay sealed has had the e2ee_mac verified over the object as it came before it reaches here.
func macOf(params chat.E2EE) func(map[string]json.RawMessage) bool {
	if m, ok := params.(interface{ SealsMAC() bool }); !ok || !m.SealsMAC() {
		return func(map[string]json.RawMessage) bool { return true }
	}
	return func(object map[string]json.RawMessage) bool {
		var mac string
		if json.Unmarshal(object[macField], &mac) != nil || len(mac) != 64 {
			return false
		}
		for i := 0; i < len(mac); i++ {
			if c := mac[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
		delete(object, macField)
		return true
	}
}

func unknownOf(object map[string]json.RawMessage, known map[string]bool, unknown []string) ([]string, bool) {
	for key, value := range object {
		switch {
		case known[key] || isEmpty(value), stopTokenFields[key] && isTokenID(value):
		case !loggableFieldName.MatchString(key):
			return nil, false
		default:
			unknown = append(unknown, key)
		}
	}
	return unknown, true
}

type gate struct {
	sealed  chat.E2EE
	stream  bool
	unknown []string
}

func (g *gate) passes(data []byte) bool {
	if whole, ok := g.sealed.(chat.Enveloped); ok {
		return whole.SealedReply(data, g.stream)
	}
	unknown, sealed := unknownFieldsOf(data, g.sealed)
	if !sealed || len(unknown) > 0 && !g.sealed.ConfirmsEncryption() {
		return false
	}
	for _, key := range unknown {
		if i, seen := slices.BinarySearch(g.unknown, key); !seen {
			g.unknown = slices.Insert(g.unknown, i, key)
		}
	}
	return true
}

var sealedCallID = regexp.MustCompile(`^"[A-Za-z0-9_-]{1,64}"$`)

func sealedCalls(raw json.RawMessage, isCiphertext func([]byte) bool) bool {
	var calls []map[string]json.RawMessage
	if json.Unmarshal(raw, &calls) != nil {
		return false
	}
	for _, call := range calls {
		for key, value := range call {
			switch {
			case isEmpty(value):
			case key == "index" && isTokenID(value), key == "id" && sealedCallID.Match(value), key == "type" && string(value) == `"function"`:
			case key == "function" && sealedFunction(value, isCiphertext):
			default:
				return false
			}
		}
	}
	return true
}

func sealedFunction(raw json.RawMessage, isCiphertext func([]byte) bool) bool {
	var fn map[string]json.RawMessage
	if json.Unmarshal(raw, &fn) != nil {
		return false
	}
	for key, value := range fn {
		if key != "name" && key != "arguments" || !isEmpty(value) && !isCiphertext(value) {
			return false
		}
	}
	return true
}

func isTokenID(raw json.RawMessage) bool {
	var id uint32
	return json.Unmarshal(raw, &id) == nil
}

func isEmpty(raw json.RawMessage) bool {
	switch string(raw) {
	case "null", `""`, "[]":
		return true
	}
	return false
}

func relayGated(body io.Reader, g *gate, write func(frame, event []byte) error, tap *usageTap) error {
	done := false
	err := sse.Frames(body, maxEvent, sse.Refuse, func(f sse.Frame) error {
		switch {
		case f.Opaque, f.Data != nil && !isDone(f.Data) && !g.passes(f.Data):
			return chat.ErrUnsealedReply
		case f.Data == nil:
			return write(f.Raw, nil)
		}
		isEnd, err := tap.observe(f.Data)
		if err != nil {
			return err
		}
		if err := write(f.Raw, f.Data); err != nil {
			return err
		}
		done = done || isEnd
		if !isEnd {
			tap.events++
		}
		return nil
	})
	if failed := tap.failedUnsaid(); failed != nil && !errors.Is(err, chat.ErrUnsealedReply) {
		return failed
	}
	if err == nil && !done {
		return sse.ErrTruncated
	}
	return err
}
