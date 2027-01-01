package openaicompat

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"

	"morse/backend/internal/capped"
	"morse/backend/internal/e2ee/ehbp"
	"morse/backend/internal/e2ee/ehbp/ehbpclient"
	"morse/backend/internal/podstate"
	"morse/backend/internal/upstream"
)

const (
	AdmitPath             = "/v1/admit"
	AdmitTicketHeader     = "X-Modelhost-Admit-Ticket"
	maxAdmitReplyBytes    = 4 << 10
	recentAdmitMarks      = 4
	headerProxyPodOnly    = "X-Morse-Pod-Only"
	headerProxyLane       = "X-Morse-Lane"
	headerProxyYieldsSlot = "X-Morse-Yields-Slot"
)

var errInvalidAdmitReply = errors.New("openaicompat: invalid pre-admit reply")

type preAdmitKey struct{}

func withPreAdmit(ctx context.Context) context.Context {
	return context.WithValue(ctx, preAdmitKey{}, true)
}

func wantsPreAdmit(ctx context.Context) bool {
	v, _ := ctx.Value(preAdmitKey{}).(bool)
	return v
}

type admitPrefixMark struct {
	Digest string `json:"digest"`
	Bytes  int    `json:"bytes"`
}

type admitRequest struct {
	Model        string            `json:"model"`
	CacheSalt    string            `json:"cache_salt,omitempty"`
	PrefixTokens int               `json:"prefix_tokens,omitempty"`
	PrefixMarks  []admitPrefixMark `json:"prefix_marks,omitempty"`
	Binding      string            `json:"binding,omitempty"`
	Lane         string            `json:"lane,omitempty"`
	YieldsSlot   bool              `json:"yields_slot,omitempty"`
}

type admitResponse struct {
	Ticket string `json:"ticket"`
}

func (s EHBPSender) preAdmit(ctx context.Context, body []byte, header http.Header, toBytes []byte) (string, error) {
	payload, err := buildAdmitPayload(body, header)
	if err != nil {
		return "", err
	}
	to, err := hpke.MLKEM768X25519().NewPublicKey(toBytes)
	if err != nil {
		return "", err
	}
	padded := ehbp.PadJSON(payload, ehbp.AdmitRequestPadStep)
	sealed, wire, err := ehbpclient.SealRequestTo(to, padded)
	if err != nil {
		return "", err
	}
	reqHeader := http.Header{
		"Accept":                   {"application/json"},
		ehbp.HeaderEncapsulatedKey: {sealed.EncapsulatedHex()},
	}
	e := s.Endpoint
	e.Confirm = ehbp.Params{}.Confirm
	e.OpenRefusal = openSealedRefusal(sealed)
	admitCtx := upstream.WithoutCallClock(upstream.WithoutAttempt(upstream.WithoutEgress(ctx)))
	resp, err := e.Open(admitCtx, upstream.Request{
		Method: http.MethodPost,
		Path:   AdmitPath,
		Header: reqHeader,
		Body:   wire,
		Reply:  upstream.ArrivesWhole,
	})
	if err != nil {
		if errors.Is(err, ehbp.ErrNotApplied) {
			return "", errInvalidAdmitReply
		}
		return "", err
	}
	defer resp.Body.Close()
	return readSealedAdmitReply(resp, sealed)
}

func readSealedAdmitReply(resp *http.Response, sealed ehbpclient.Request) (string, error) {
	raw, err := capped.ReadAll(resp.Body, maxAdmitReplyBytes)
	if err != nil {
		return "", errInvalidAdmitReply
	}
	opener, err := sealed.Reply(resp.Header.Get(ehbp.HeaderResponseNonce))
	if err != nil {
		return "", errInvalidAdmitReply
	}
	plain, err := opener.OpenAll(bytes.NewReader(raw))
	if err != nil {
		return "", errInvalidAdmitReply
	}
	var reply admitResponse
	if json.Unmarshal(plain, &reply) != nil || reply.Ticket == "" {
		return "", errInvalidAdmitReply
	}
	return reply.Ticket, nil
}

func shouldFallbackFromPreAdmit(err error) bool {
	if errors.Is(err, errInvalidAdmitReply) {
		return true
	}
	if podstate.HandedBack(err) || isKeyChanged(err) {
		return false
	}
	refused, ok := errors.AsType[upstream.Refused](err)
	if !ok {
		return false
	}
	switch refused.Status {
	case http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType:
		return true
	}
	return false
}

func buildAdmitPayload(body []byte, header http.Header) ([]byte, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil, err
	}
	model := admitStringField(fields, "model", header, "")
	if model == "" {
		return nil, errors.New("openaicompat: pre-admit missing model")
	}
	salt := cmp.Or(admitStringField(fields, "cache_salt", nil, ""), admitStringField(fields, "user_cache_secret", nil, ""))
	binding := "flexible"
	if admitBoolField(fields, "pod_only", header, headerProxyPodOnly) {
		binding = "pod_only"
	}
	req := admitRequest{
		Model:      model,
		CacheSalt:  salt,
		Binding:    binding,
		Lane:       admitStringField(fields, "lane", header, headerProxyLane),
		YieldsSlot: admitBoolField(fields, "yields_slot", header, headerProxyYieldsSlot),
	}
	req.PrefixTokens, req.PrefixMarks = computeAdmitPrefix(model, salt, fields)
	return json.Marshal(req)
}

func admitStringField(fields map[string]json.RawMessage, key string, header http.Header, headerName string) string {
	if raw, ok := fields[key]; ok {
		var v string
		if json.Unmarshal(raw, &v) == nil && v != "" {
			return v
		}
	}
	if header != nil && headerName != "" {
		return header.Get(headerName)
	}
	return ""
}

func admitBoolField(fields map[string]json.RawMessage, key string, header http.Header, headerName string) bool {
	if raw, ok := fields[key]; ok {
		var v bool
		if json.Unmarshal(raw, &v) == nil {
			return v
		}
	}
	if header == nil || headerName == "" {
		return false
	}
	v := header.Get(headerName)
	return v == "true" || v == "1"
}

func computeAdmitPrefix(model, salt string, fields map[string]json.RawMessage) (int, []admitPrefixMark) {
	tools := len(fields["tools"])
	rawMsgs := bytes.TrimSpace(fields["messages"])
	tokens := (tools + len(rawMsgs) + 3) / 4
	if salt == "" || len(rawMsgs) == 0 {
		return tokens, nil
	}
	ends := jsonArrayElementEnds(rawMsgs)
	if len(ends) == 0 {
		return tokens, nil
	}
	h := sha256.New()
	_, _ = h.Write([]byte(model + "\x00" + salt + "\x00"))
	for _, name := range []string{"tools", "tool_choice", "response_format", "reasoning_effort", "parallel_tool_calls"} {
		raw := fields[name]
		_, _ = h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(raw))))
		_, _ = h.Write(raw)
	}
	at := 0
	var marks []admitPrefixMark
	for i, end := range ends {
		if i >= 64 && i%16 != 0 && i != len(ends)-1 {
			continue
		}
		_, _ = h.Write(rawMsgs[at:end])
		at = end
		sum := h.Sum(nil)
		marks = append(marks, admitPrefixMark{Digest: hex.EncodeToString(sum), Bytes: tools + at})
	}
	return tokens, sampleAdmitMarks(marks)
}

func sampleAdmitMarks(marks []admitPrefixMark) []admitPrefixMark {
	n := len(marks)
	if n <= 8 {
		return marks
	}
	var idx []int
	add := func(i int) {
		if i < 0 || i >= n {
			return
		}
		if len(idx) == 0 || idx[len(idx)-1] < i {
			idx = append(idx, i)
		}
	}
	add(0)
	tail := n - recentAdmitMarks
	for _, stride := range [...]int{32, 16, 8, 4} {
		if p := tail - stride; p > 0 {
			add(p)
		}
	}
	for i := tail; i < n; i++ {
		add(i)
	}
	out := make([]admitPrefixMark, len(idx))
	for j, i := range idx {
		out[j] = marks[i]
	}
	return out
}

func jsonArrayElementEnds(raw []byte) []int {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('[') {
		return nil
	}
	var ends []int
	for dec.More() {
		var elem json.RawMessage
		if err := dec.Decode(&elem); err != nil {
			return nil
		}
		ends = append(ends, int(dec.InputOffset()))
	}
	return ends
}
