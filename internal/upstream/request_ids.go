package upstream

import (
	"context"
	"encoding/json"
	"net/http"
)

// why: a vendor's abuse notice names the call by this ID alone. Bedrock and fal name theirs their own way.
var requestIDHeaders = [...]string{"Request-Id", "X-Request-Id", "X-Amzn-Requestid", "X-Fal-Request-Id"}

const maxRequestID = 128

type requestIDsKey struct{}

func WithRequestIDs(ctx context.Context, note func(id string)) context.Context {
	return context.WithValue(ctx, requestIDsKey{}, note)
}

func NoteRequestID(ctx context.Context, id string) {
	if note, ok := ctx.Value(requestIDsKey{}).(func(string)); ok && ValidRequestID(id) {
		note(id)
	}
}

// why: the record promises to hold nothing of a message, so a header or field that holds text is not kept.
func ValidRequestID(id string) bool {
	if id == "" || len(id) > maxRequestID || !alphanumeric(id[0]) {
		return false
	}
	for i := range len(id) {
		switch c := id[i]; {
		case alphanumeric(c):
		case c == '.', c == '_', c == ':', c == '/', c == '+', c == '=', c == '-':
		default:
			return false
		}
	}
	return true
}

func alphanumeric(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func headerRequestID(h http.Header) string {
	for _, name := range requestIDHeaders {
		if id := h.Get(name); ValidRequestID(id) {
			return id
		}
	}
	return ""
}

func NotingReplyID(resp *http.Response, each func(data []byte) (bool, error)) func(data []byte) (bool, error) {
	if !wantsReplyID(resp) {
		return each
	}
	// why: a host that names no reply must not have every event of it decoded a second time.
	tries := 4
	return func(data []byte) (bool, error) {
		if tries > 0 {
			tries--
			if noteReplyID(resp, data) {
				tries = 0
			}
		}
		return each(data)
	}
}

func NoteReplyID(resp *http.Response, body []byte) {
	if wantsReplyID(resp) {
		noteReplyID(resp, body)
	}
}

func NoteNamedReply(resp *http.Response, id string) {
	if wantsReplyID(resp) {
		NoteRequestID(resp.Request.Context(), id)
	}
}

func wantsReplyID(resp *http.Response) bool {
	return resp.Request != nil && resp.Request.Context().Value(requestIDsKey{}) != nil && headerRequestID(resp.Header) == ""
}

func noteReplyID(resp *http.Response, data []byte) bool {
	var reply struct {
		ID         string `json:"id"`
		ResponseID string `json:"responseId"`
	}
	if json.Unmarshal(data, &reply) != nil {
		return false
	}
	for _, id := range [...]string{reply.ID, reply.ResponseID} {
		if ValidRequestID(id) {
			NoteRequestID(resp.Request.Context(), id)
			return true
		}
	}
	return false
}
