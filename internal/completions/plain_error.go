package completions

import (
	"bytes"
	"encoding/json"
	"errors"

	"morse/backend/internal/apierr"
	"morse/backend/internal/sse"
)

var plainReplyKeys = []string{"choices", "candidates", "promptFeedback", "content", "output", "response"}

// why: Anthropic, Gemini and Responses always stream upstream, so a 200 plain JSON error body arrives as
// PlainBodyError rather than an SSE event; matching error-only bodies settles them as refusals at no cost.
func plainError(err error, w *Writer) error {
	plain, ok := errors.AsType[sse.PlainBodyError](err)
	if !ok {
		return nil
	}
	obj, fields, ok := plainErrorObject(plain.Body)
	if !ok {
		return nil
	}
	return classifyPlainError(obj, fields, w)
}

func plainErrorObject(body []byte) ([]byte, map[string]json.RawMessage, bool) {
	obj, ok := unwrapPlainObject(body)
	if !ok {
		return nil, nil, false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(obj, &fields) != nil || fields == nil || hasReplyFields(fields) {
		return nil, nil, false
	}
	eventType, ok := optionalString(fields["type"])
	if !ok || (eventType != "" && eventType != "error") {
		return nil, nil, false
	}
	return obj, fields, true
}

func unwrapPlainObject(body []byte) ([]byte, bool) {
	body = bytes.TrimSpace(body)
	if len(body) > 0 && body[0] == '[' {
		var items []json.RawMessage
		if json.Unmarshal(body, &items) != nil || len(items) != 1 {
			return nil, false
		}
		body = bytes.TrimSpace(items[0])
	}
	if len(body) == 0 || body[0] != '{' {
		return nil, false
	}
	return body, true
}

func hasReplyFields(fields map[string]json.RawMessage) bool {
	for _, key := range plainReplyKeys {
		if _, present := fields[key]; present {
			return true
		}
	}
	msg, present := fields["message"]
	return present && isJSONObject(msg)
}

func classifyPlainError(obj []byte, fields map[string]json.RawMessage, w *Writer) error {
	if errRaw, hasErr := fields["error"]; hasErr {
		return classifyErrorField(obj, errRaw, fields["code"], w)
	}
	eventType, _ := optionalString(fields["type"])
	if eventType != "error" {
		return nil
	}
	return classifyFlatError(obj, fields["code"], fields["message"], w)
}

func classifyErrorField(obj []byte, errRaw, topCode json.RawMessage, w *Writer) error {
	trimmed := bytes.TrimSpace(errRaw)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] == '{' {
		return classifyNestedError(obj, trimmed, topCode, w)
	}
	if _, ok := nonEmptyString(trimmed); !ok {
		return nil
	}
	return classifyCode(obj, topCode, w)
}

func classifyNestedError(obj, errObj, topCode json.RawMessage, w *Writer) error {
	var nested struct {
		Code json.RawMessage `json:"code"`
		Type json.RawMessage `json:"type"`
	}
	if json.Unmarshal(errObj, &nested) != nil {
		return nil
	}
	if code, ok := nonEmptyString(nested.Code); ok {
		if known, matched := apierr.VendorCode(code); matched {
			return w.Fail(code, known)
		}
	}
	if errType, ok := nonEmptyString(nested.Type); ok {
		if known, matched := apierr.VendorCode(errType); matched {
			return w.Fail(errType, known)
		}
	}
	if status, ok := httpStatus(nested.Code); ok {
		return w.Fail("", apierr.SanitizedUpstreamError(status, obj))
	}
	return classifyCode(obj, topCode, w)
}

func classifyFlatError(obj, topCode, topMessage json.RawMessage, w *Writer) error {
	if _, hasCode := nonEmptyString(topCode); hasCode {
		return classifyCode(obj, topCode, w)
	}
	if _, hasStatus := httpStatus(topCode); hasStatus {
		return classifyCode(obj, topCode, w)
	}
	if _, hasMsg := nonEmptyString(topMessage); hasMsg {
		return w.Fail("", apierr.ErrUpstream)
	}
	return nil
}

func classifyCode(obj, raw json.RawMessage, w *Writer) error {
	if code, ok := nonEmptyString(raw); ok {
		return w.Fail(code, apierr.ErrUpstream)
	}
	if status, ok := httpStatus(raw); ok {
		return w.Fail("", apierr.SanitizedUpstreamError(status, obj))
	}
	return w.Fail("", apierr.ErrUpstream)
}

func isJSONObject(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '{'
}

func optionalString(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return "", true
	}
	var s string
	if json.Unmarshal(trimmed, &s) != nil {
		return "", false
	}
	return s, true
}

func nonEmptyString(raw json.RawMessage) (string, bool) {
	var s string
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' || json.Unmarshal(trimmed, &s) != nil || s == "" {
		return "", false
	}
	return s, true
}

func httpStatus(raw json.RawMessage) (int, bool) {
	var n int
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || json.Unmarshal(trimmed, &n) != nil || n < 400 || n > 599 {
		return 0, false
	}
	return n, true
}
