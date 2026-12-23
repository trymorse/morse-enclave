package tinfoil

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"morse/backend/internal/apierr"
	"morse/backend/internal/privacyveil"
	"morse/backend/internal/upstream"
)

const (
	redactPath       = "/redact"
	maxRedaction     = 4 << 20
	headerBilledCall = "X-Tinfoil-Billable-Requests"
	headerBilledIn   = "X-Tinfoil-Billable-Input-Tokens"
)

// Filter is Tinfoil's privacy filter, which finds the personal details in text inside its attested enclave. It is
// reached over a client pinned to the TLS key the enclave's report binds, and sends no text unless the gate holds a
// verified report.
type Filter struct {
	endpoint upstream.Endpoint
	gate     Gate
	// sealTo is the X25519 key of the filter's latest verified report, which every request's body is sealed to with
	// EHBP, so the text stays sealed to the attested guest even past a TLS terminator in front of it. Nil sends the
	// body in the clear, for the verify skill's stand-in alone.
	sealTo func() ([32]byte, bool)
}

var _ privacyveil.Filter = (*Filter)(nil)

func NewFilter(baseURL, apiKey string, pinned *http.Client, gate Gate, sealTo func() ([32]byte, bool)) *Filter {
	return &Filter{endpoint: upstream.Endpoint{BaseURL: baseURL, Auth: upstream.Bearer(apiKey), HTTP: pinned, Refuse: refuseRedaction}, gate: gate, sealTo: sealTo}
}

// why: the filter's error body can quote the chat, so refuseRedaction extracts only a fixed refusal code and drops every other byte.
func refuseRedaction(r upstream.Reply) error {
	var code privacyveil.FilterCode
	if r.BodyErr == nil {
		code = filterRefusalCode(r.Body)
	}
	return privacyveil.FilterRefused{Status: r.Status, Code: code}
}

func filterRefusalCode(body []byte) privacyveil.FilterCode {
	if code := privacyveil.ParseFilterCode(apierr.VendorCodeToLog(body)); code != privacyveil.FilterCodeNone {
		return code
	}
	var envelope struct {
		Error struct {
			Code string `json:"code"`
			Type string `json:"type"`
		} `json:"error"`
		Code string `json:"code"`
		Type string `json:"type"`
	}
	if json.Unmarshal(body, &envelope) != nil {
		return privacyveil.FilterCodeNone
	}
	for _, candidate := range []string{envelope.Error.Code, envelope.Error.Type, envelope.Code, envelope.Type} {
		if code := privacyveil.ParseFilterCode(candidate); code != privacyveil.FilterCodeNone {
			return code
		}
	}
	return privacyveil.FilterCodeNone
}

func (f *Filter) Redact(ctx context.Context, text string) (privacyveil.Redaction, error) {
	if !f.gate.Ready() {
		return privacyveil.Redaction{}, privacyveil.ErrUnattested
	}
	body, _ := json.Marshal(struct {
		Text string `json:"text"`
	}{text})
	var out struct {
		Spans *[]struct {
			Label      string `json:"label"`
			Start, End int
			Text       string `json:"text"`
		} `json:"detected_spans"`
	}
	reply, err := f.send(ctx, body, &out)
	switch {
	case errors.Is(err, upstream.ErrMalformed):
		return privacyveil.Redaction{}, privacyveil.ErrMalformed
	case err != nil:
		return privacyveil.Redaction{}, err
	case out.Spans == nil:
		// A reply that does not list what it found, as one whose schema moved the list would, vouches for no text.
		return privacyveil.Redaction{}, privacyveil.ErrMalformed
	}
	r := privacyveil.Redaction{Requests: headerCount(reply.Header, headerBilledCall, 1), InputTokens: headerCount(reply.Header, headerBilledIn, 0)}
	for _, s := range *out.Spans {
		start, end, ok := privacyveil.ByteOffsets(text, s.Start, s.End)
		if !ok || text[start:end] != s.Text {
			return r, privacyveil.ErrMalformed
		}
		r.Spans = append(r.Spans, privacyveil.LabeledSpan{Start: start, End: end, Label: s.Label})
	}
	return r, nil
}

// send posts body to /redact and reads the reply into out: sealed with EHBP to the verified report's key, whose
// reply must come back sealed too, or in the clear to the stand-in. The billing headers travel in the clear.
func (f *Filter) send(ctx context.Context, body []byte, out any) (upstream.Reply, error) {
	if f.sealTo == nil {
		return f.endpoint.JSON(ctx, upstream.Request{Method: http.MethodPost, Path: redactPath, Body: body}, out, maxRedaction)
	}
	key, ok := f.sealTo()
	if !ok {
		return upstream.Reply{}, privacyveil.ErrUnattested
	}
	reply, plain, err := postSealed(ctx, f.endpoint, key, redactPath, nil, body, maxRedaction)
	if err != nil {
		return reply, err
	}
	if json.Unmarshal(plain, out) != nil {
		return reply, upstream.ErrMalformed
	}
	return reply, nil
}

func headerCount(h http.Header, name string, otherwise int) int {
	n, err := strconv.Atoi(h.Get(name))
	if err != nil || n < 0 {
		return otherwise
	}
	return n
}
