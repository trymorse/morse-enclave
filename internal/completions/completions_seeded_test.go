// test-kind: Seeded input run for a parser or codec

package completions_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"morse/backend/internal/apierr"
	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
	"morse/backend/internal/completions"
	"morse/backend/internal/sse"
	"morse/backend/internal/upstream"
)

type seededTranslator struct {
	emitBadTool bool
}

func (t seededTranslator) Request(conv completions.Conversation) (string, string, any) {
	system, exchanges := conv.Alternating()
	var carried []completions.ReasoningState
	for _, turn := range conv.Turns {
		if st, ok := conv.StateOf(turn, "m"); ok {
			carried = append(carried, st)
		}
	}
	var schemas []json.RawMessage
	for _, tool := range conv.Tools {
		schemas = append(schemas, tool.Schema())
	}
	return "/v1/run", "text/event-stream", map[string]any{
		"system":    system,
		"exchanges": len(exchanges),
		"carried":   len(carried),
		"schemas":   schemas,
	}
}

func (t seededTranslator) Events(w *completions.Writer) func([]byte) (bool, error) {
	return func(data []byte) (bool, error) {
		switch string(data) {
		case "reason":
			_ = w.Reasoning("")
			_ = w.Reasoning("thought")
			w.ReasoningBlock()
			_ = w.Reasoning("more")
			return false, nil
		case "tool":
			if t.emitBadTool {
				return false, w.ToolStart(0, "", "bad")
			}
			_ = w.ToolStart(0, "c1", "fn")
			_ = w.ToolArguments(0, "")
			_ = w.ToolArguments(0, `{"a":1}`)
			return false, nil
		case "state":
			_ = w.ReasoningState("m", completions.ReasoningState{Layout: "rt", Items: []json.RawMessage{json.RawMessage(`{"x":1}`)}})
			return false, nil
		case "done":
			_ = w.Finish(completions.FinishStop)
			return true, nil
		}
		return false, nil
	}
}

func TestSeededCompletionsConversationParsingAndErrors(t *testing.T) {
	rng := rand.New(rand.NewPCG(4272, 21))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: reason\n\ndata: tool\n\ndata: state\n\ndata: done\n\n")
	}))
	defer srv.Close()

	p := &completions.Provider{
		Endpoint:      upstream.Endpoint{BaseURL: srv.URL, HTTP: srv.Client()},
		Translator:    seededTranslator{},
		ReasoningView: catalog.ReasoningHidden,
	}

	for i := range 12 {
		body := fmt.Sprintf(`{"model":"m","stream":true,"tools":[{"type":"function","function":{"name":"f%d","parameters":{"properties":{"x":{"type":"string"}}}}}],"messages":[`+
			`{"role":"system","content":"sys-%d"},`+
			`{"role":"assistant","content":"first-%d"},`+
			`{"role":"assistant","content":"second-%d"},`+
			`{"role":"user","content":"u-%d"}]}`, i, rng.IntN(100), i, i, i)
		req, err := chat.ParseRequest(strings.NewReader(body))
		if err != nil {
			t.Fatalf("seed %d: parse: %v", i, err)
		}
		var chunks []string
		call := chat.Call{Request: req, OutputLimit: 512, CarryReasoning: true}
		if _, err := p.Stream(context.Background(), call, func(c chat.Chunk) error {
			var buf strings.Builder
			_, _ = c.WriteTo(&buf)
			chunks = append(chunks, buf.String())
			return nil
		}); err != nil {
			t.Fatalf("seed %d: Stream: %v", i, err)
		}
		joined := strings.Join(chunks, "\n")
		if strings.Contains(joined, "thought") {
			t.Fatalf("seed %d: hidden reasoning leaked into chunks", i)
		}
		if !strings.Contains(joined, `"reasoning_state"`) {
			t.Fatalf("seed %d: expected encoded reasoning_state chunk", i)
		}
	}

	invalidBodies := []string{
		`{"model":"m","tools":"bad","messages":[{"role":"user","content":"hi"}]}`,
		`{"model":"m","messages":"not-array"}`,
		`{"model":"m","tools":[{"type":"other","function":{"name":"f"}}],"messages":[{"role":"user","content":"hi"}]}`,
		`{"model":"m","tools":[{"type":"function","function":{"name":"f","parameters":[]}}],"messages":[{"role":"user","content":"hi"}]}`,
		`{"model":"m","tool_choice":"bogus","messages":[{"role":"user","content":"hi"}]}`,
		`{"model":"m","tool_choice":{"type":"function"},"messages":[{"role":"user","content":"hi"}]}`,
		`{"model":"m","tool_choice":{"type":"function","function":{"name":""}},"messages":[{"role":"user","content":"hi"}]}`,
		`{"model":"m","messages":[{"role":"assistant","content":123}]}`,
		`{"model":"m","messages":[{"role":"tool","tool_call_id":"","content":"x"}]}`,
		`{"model":"m","messages":[{"role":"bogus","content":"x"}]}`,
		`{"model":"m","messages":[{"role":"assistant","tool_calls":[{"id":"","type":"function","function":{"name":"f","arguments":"{}"}}]}]}`,
		`{"model":"m","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://example.com/a.png"}}]}]}`,
		`{"model":"m","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/bmp;base64,AA=="}}]}]}`,
		`{"model":"m","messages":[{"role":"user","content":[{"type":"audio","data":"x"}]}]}`,
		`{"model":"m","messages":[{"role":"system","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,AA=="}}]}]}`,
	}
	for idx, bad := range invalidBodies {
		req, err := chat.ParseRequest(strings.NewReader(bad))
		if err != nil {
			continue
		}
		if _, err := p.Stream(context.Background(), chat.Call{Request: req, OutputLimit: 512}, func(chat.Chunk) error { return nil }); err == nil {
			t.Fatalf("invalid[%d]: Stream accepted %s", idx, bad)
		}
	}
}

func TestSeededCompletionsStateRetryAndBadToolStart(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), `"carried":1`) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":{"message":"stale reasoning"}}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: reason\n\ndata: state\n\ndata: done\n\n")
	}))
	defer srv.Close()

	p := &completions.Provider{
		Endpoint:   upstream.Endpoint{BaseURL: srv.URL, HTTP: srv.Client()},
		Translator: seededTranslator{},
	}

	req1, _ := chat.ParseRequest(strings.NewReader(`{"model":"m","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	var state string
	_, err := p.Stream(context.Background(), chat.Call{Request: req1, OutputLimit: 512, CarryReasoning: true}, func(c chat.Chunk) error {
		var buf strings.Builder
		_, _ = c.WriteTo(&buf)
		var parsed struct {
			Choices []struct {
				Delta struct {
					ReasoningState *string `json:"reasoning_state"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if json.Unmarshal([]byte(buf.String()), &parsed) == nil && len(parsed.Choices) > 0 && parsed.Choices[0].Delta.ReasoningState != nil {
			state = *parsed.Choices[0].Delta.ReasoningState
		}
		return nil
	})
	if err != nil || state == "" {
		t.Fatalf("round 1 err=%v state=%q", err, state)
	}

	req2Body := fmt.Sprintf(`{"model":"m","stream":true,"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"ok","reasoning_state":%q},{"role":"user","content":"next"}]}`, state)
	req2, _ := chat.ParseRequest(strings.NewReader(req2Body))
	sawForget := false
	_, err = p.Stream(context.Background(), chat.Call{Request: req2, OutputLimit: 512, CarryReasoning: true}, func(c chat.Chunk) error {
		var buf strings.Builder
		_, _ = c.WriteTo(&buf)
		if strings.Contains(buf.String(), `"reasoning_state":""`) {
			sawForget = true
		}
		return nil
	})
	if err != nil || !sawForget || calls < 3 {
		t.Fatalf("retry round err=%v sawForget=%t calls=%d", err, sawForget, calls)
	}

	for _, badState := range []string{"!!!not-base64!!!", "e30"} {
		badBody := fmt.Sprintf(`{"model":"m","stream":true,"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"ok","reasoning_state":%q},{"role":"user","content":"next"}]}`, badState)
		badReq, _ := chat.ParseRequest(strings.NewReader(badBody))
		if _, err := p.Stream(context.Background(), chat.Call{Request: badReq, OutputLimit: 512, CarryReasoning: true}, func(chat.Chunk) error { return nil }); err != nil {
			t.Fatalf("badState %q failed: %v", badState, err)
		}
	}
}

func TestSeededCompletionsMalformedToolStart(t *testing.T) {
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: tool\n\n")
	}))
	defer badSrv.Close()
	badToolP := &completions.Provider{
		Endpoint:   upstream.Endpoint{BaseURL: badSrv.URL, HTTP: badSrv.Client()},
		Translator: seededTranslator{emitBadTool: true},
	}
	req1, _ := chat.ParseRequest(strings.NewReader(`{"model":"m","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	if _, err := badToolP.Stream(context.Background(), chat.Call{Request: req1, OutputLimit: 512}, func(chat.Chunk) error { return nil }); err == nil || errors.Is(err, context.Canceled) {
		t.Fatalf("expected malformed tool call error, got %v", err)
	}
}

func TestSeededCompletionsReasoningStateBindingAndTamperRefusal(t *testing.T) {
	rng := rand.New(rand.NewPCG(4272, 22))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: state\n\ndata: done\n\n")
	}))
	defer srv.Close()

	p := &completions.Provider{
		Endpoint:   upstream.Endpoint{BaseURL: srv.URL, HTTP: srv.Client()},
		Translator: seededTranslator{},
	}
	req, _ := chat.ParseRequest(strings.NewReader(`{"model":"m","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	var state string
	if _, err := p.Stream(context.Background(), chat.Call{Request: req, OutputLimit: 512, CarryReasoning: true}, func(c chat.Chunk) error {
		var buf strings.Builder
		_, _ = c.WriteTo(&buf)
		var parsed struct {
			Choices []struct {
				Delta struct {
					ReasoningState *string `json:"reasoning_state"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if json.Unmarshal([]byte(buf.String()), &parsed) == nil && len(parsed.Choices) > 0 && parsed.Choices[0].Delta.ReasoningState != nil {
			state = *parsed.Choices[0].Delta.ReasoningState
		}
		return nil
	}); err != nil || state == "" {
		t.Fatalf("emit state: err=%v state=%q", err, state)
	}

	turn := completions.Turn{Role: completions.Assistant, ReasoningState: state}
	good := completions.Conversation{Endpoint: srv.URL, CarryReasoning: true}
	if _, ok := good.StateOf(turn, "m"); !ok {
		t.Fatal("StateOf rejected matching endpoint and model")
	}
	if _, ok := (completions.Conversation{Endpoint: srv.URL, CarryReasoning: false}).StateOf(turn, "m"); ok {
		t.Fatal("StateOf accepted state when CarryReasoning is false")
	}
	if _, ok := (completions.Conversation{Endpoint: srv.URL + fmt.Sprintf("/other-%d", rng.IntN(100)), CarryReasoning: true}).StateOf(turn, "m"); ok {
		t.Fatal("StateOf accepted state bound to a different endpoint")
	}
	if _, ok := good.StateOf(turn, fmt.Sprintf("other-model-%d", rng.IntN(100))); ok {
		t.Fatal("StateOf accepted state bound to a different model")
	}
	if _, ok := good.StateOf(completions.Turn{Role: completions.User, ReasoningState: state}, "m"); ok {
		t.Fatal("StateOf accepted state on a user turn")
	}
	if _, ok := good.StateOf(completions.Turn{Role: completions.Assistant, ReasoningState: "!!!not-base64!!!"}, "m"); ok {
		t.Fatal("StateOf accepted invalid base64 reasoning state")
	}
	wrongVersion := mutateReasoningState(t, state, func(m map[string]any) { m["v"] = 2 })
	if _, ok := good.StateOf(completions.Turn{Role: completions.Assistant, ReasoningState: wrongVersion}, "m"); ok {
		t.Fatal("StateOf accepted wrong version with valid binding")
	}
	emptyItems := mutateReasoningState(t, state, func(m map[string]any) { m["items"] = []any{} })
	if _, ok := good.StateOf(completions.Turn{Role: completions.Assistant, ReasoningState: emptyItems}, "m"); ok {
		t.Fatal("StateOf accepted empty items with valid binding")
	}
}

func mutateReasoningState(t *testing.T, state string, edit func(map[string]any)) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(state)
	if err != nil {
		t.Fatalf("decode good state: %v", err)
	}
	var wire map[string]any
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatalf("unmarshal good state: %v", err)
	}
	edit(wire)
	out, err := json.Marshal(wire)
	if err != nil {
		t.Fatalf("marshal mutated state: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(out)
}

type plainRefusalCase struct {
	name, ct, body string
	want           apierr.Error
}

func checkPlainRefusal(t *testing.T, p *completions.Provider, call chat.Call, tc plainRefusalCase) {
	t.Helper()
	const secret = "VENDOR-SECRET-8525"
	for _, stream := range []bool{true, false} {
		var callErr error
		if stream {
			_, callErr = p.Stream(context.Background(), call, func(chat.Chunk) error { return nil })
		} else {
			_, _, callErr = p.Complete(context.Background(), call)
		}
		var got apierr.Error
		if !errors.As(callErr, &got) || got != tc.want {
			t.Fatalf("%s (readsToEnd=%t stream=%t): err = %v, want %v", tc.name, p.ReadsToEnd, stream, callErr, tc.want)
		}
		if strings.Contains(callErr.Error(), secret) || strings.Contains(string(got.Envelope()), secret) {
			t.Fatalf("%s: vendor secret leaked: %v %s", tc.name, callErr, got.Envelope())
		}
	}
}

func TestSeededCompletionsPlainErrorBodyClassification(t *testing.T) {
	t.Log("intent: completions.Provider classifies error-only plain JSON 200 bodies as sanitized refusals and leaves other plain or cut bodies ErrTruncated (MORS-8525)")
	const secret = "VENDOR-SECRET-8525"
	var replyCT, replyBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", replyCT)
		_, _ = io.WriteString(w, replyBody)
	}))
	defer srv.Close()

	req, err := chat.ParseRequest(strings.NewReader(`{"model":"m","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	call := chat.Call{Request: req, OutputLimit: 512}

	refusals := []plainRefusalCase{
		{"openai 500 json", "application/json", `{"error":{"message":"` + secret + `","type":"server_error","code":500}}`, apierr.ErrUpstream},
		{"openai 500 under sse content type", "text/event-stream", `{"error":{"message":"` + secret + `","type":"server_error","code":500}}`, apierr.ErrUpstream},
		{"pretty multiline", "application/json", "\n{\n  \"error\": {\n    \"message\": \"" + secret + "\",\n    \"code\": 500\n  }\n}\n", apierr.ErrUpstream},
		{"anthropic api_error", "application/json", `{"type":"error","error":{"type":"api_error","message":"` + secret + `"}}`, apierr.ErrUpstream},
		{"anthropic overloaded", "application/json", `{"type":"error","error":{"type":"overloaded_error","message":"` + secret + `"}}`, apierr.ErrUpstreamBusy},
		{"responses flat rate limit", "application/json", `{"type":"error","code":"rate_limit_exceeded","message":"` + secret + `"}`, apierr.ErrUpstreamBusy},
		{"responses flat server error", "application/json", `{"type":"error","code":"server_error","message":"` + secret + `"}`, apierr.ErrUpstream},
		{"responses flat message only", "application/json", `{"type":"error","message":"` + secret + `"}`, apierr.ErrUpstream},
		{"responses context overflow", "application/json", `{"error":{"type":"invalid_request_error","code":"context_length_exceeded","message":"` + secret + `"}}`, apierr.ErrContextLengthExceeded},
		{"gemini 500 object", "application/json", `{"error":{"code":500,"message":"` + secret + `","status":"INTERNAL"}}`, apierr.ErrUpstream},
		{"gemini 500 array", "application/json", `[{"error":{"code":500,"message":"` + secret + `","status":"INTERNAL"}}]`, apierr.ErrUpstream},
		{"gemini 429", "application/json", `{"error":{"code":429,"message":"` + secret + `","status":"RESOURCE_EXHAUSTED"}}`, apierr.ErrUpstreamBusy},
		{"gemini 400", "application/json", `{"error":{"code":400,"message":"` + secret + `","status":"INVALID_ARGUMENT"}}`, apierr.ErrInvalidRequest},
		{"string error", "application/json", `{"code":"server_error","error":"` + secret + `"}`, apierr.ErrUpstream},
	}
	for _, readsToEnd := range []bool{false, true} {
		p := &completions.Provider{
			Endpoint:   upstream.Endpoint{BaseURL: srv.URL, HTTP: srv.Client()},
			Translator: seededTranslator{},
			ReadsToEnd: readsToEnd,
		}
		for _, tc := range refusals {
			replyCT, replyBody = tc.ct, tc.body
			checkPlainRefusal(t, p, call, tc)
		}
	}

	nonErrors := []struct {
		name, body string
	}{
		{"null error", `{"error":null}`},
		{"empty string error", `{"error":""}`},
		{"false error", `{"error":false}`},
		{"numeric error", `{"error":0}`},
		{"array error", `{"error":[]}`},
		{"empty object", `{}`},
		{"bare type error", `{"type":"error"}`},
		{"type error with null error", `{"type":"error","error":null}`},
		{"other event type", `{"type":"ping","error":{"code":500}}`},
		{"choices with error", `{"choices":[],"error":{"code":500}}`},
		{"candidates with error", `{"candidates":[],"error":{"code":500}}`},
		{"content with error", `{"content":[],"error":{"type":"api_error"}}`},
		{"output with error", `{"output":[],"error":{"code":"server_error"}}`},
		{"response with error", `{"response":{},"error":{"code":"server_error"}}`},
		{"message object with error", `{"message":{"role":"assistant"},"error":{"type":"api_error"}}`},
		{"two-element array", `[{"error":{"code":500}},{"error":{"code":500}}]`},
		{"empty array", `[]`},
		{"truncated json", `{"error":{"code":500`},
		{"html", `<html>502 Bad Gateway</html>`},
		{"keepalive", ": keepalive\n\n"},
		{"empty", ""},
	}
	p := &completions.Provider{Endpoint: upstream.Endpoint{BaseURL: srv.URL, HTTP: srv.Client()}, Translator: seededTranslator{}}
	for _, tc := range nonErrors {
		replyCT, replyBody = "application/json", tc.body
		_, callErr := p.Stream(context.Background(), call, func(chat.Chunk) error { return nil })
		if !errors.Is(callErr, sse.ErrTruncated) || errors.As(callErr, new(apierr.Error)) {
			t.Fatalf("%s: err = %v, want non-refusal ErrTruncated", tc.name, callErr)
		}
	}
}
