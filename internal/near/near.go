package near

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/attestation"
	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
	"morse/backend/internal/e2ee"
	wire "morse/backend/internal/e2ee/near"
	"morse/backend/internal/openaicompat"
	"morse/backend/internal/upstream"
)

const (
	reportPath     = "/v1/attestation/report"
	signaturePath  = "/v1/signature/"
	maxReport      = 16 << 20
	staleServerKey = "stale_model_key"
	maxSignature   = 1 << 20
)

var (
	receiptID         = regexp.MustCompile(`^(?:[0-9a-f]{32}|chatcmpl-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)
	errInvalidReceipt = &chat.InvalidReceiptID{Form: "32 lowercase hexadecimal characters, or chatcmpl- followed by a lowercase UUID"}
	errKeyRotated     = fmt.Errorf("%w: NEAR no longer holds the pinned model key", apierr.ErrUnattested)
	errServerKeyStale = fmt.Errorf("%w: no server of the model holds the key the chat was sealed to any more", apierr.ErrUnattested)
	errInvalidNonce   = &chat.InvalidNonce{Form: "exactly 64 hexadecimal characters for this model, the 32 bytes NEAR binds into its report"}
)

type SigningKey [32]byte

func (k SigningKey) String() string { return hex.EncodeToString(k[:]) }

type Gate interface {
	Ready() bool
	Holds(SigningKey) bool
	// Held is a key a verified report lists now, the least in byte order.
	Held() (SigningKey, bool)
	Forget(SigningKey)
}

type PerServerGate interface {
	Holds(SigningKey) bool
	Reverify(context.Context) error
	Wake()
}

// gpuDeadline bounds NVIDIA's judgment, so a slow NRAS withholds the verdicts instead of holding
// back NEAR's report, which the client needs either way.
const gpuDeadline = 10 * time.Second

type GPUVerdicts func(ctx context.Context, report []byte, nonce attestation.Nonce) map[string]attestation.GPUVerdict

type Gateway struct{ upstream.Endpoint }

type Route struct {
	openaicompat.Provider
	Gateway
	model     string
	gate      Gate
	perServer PerServerGate
	gpu       GPUVerdicts
	relay     openaicompat.Relay
	onBehalf  openaicompat.Provider
}

var (
	_ chat.Provider  = (*Route)(nil)
	_ chat.Attester  = (*Route)(nil)
	_ chat.Relayer   = (*Route)(nil)
	_ chat.Receipter = (*Route)(nil)
)

func NewGateway(baseURL, apiKey string, client *http.Client) Gateway {
	return Gateway{upstream.Objects(baseURL, apiKey, client)}
}

func New(baseURL, upstreamModel, apiKey string, client *http.Client, gate Gate, gpu GPUVerdicts) *Route {
	gateway := NewGateway(baseURL, apiKey, client)
	sealed := gateway.Endpoint
	sealed.Refuse = refuseSealed
	// why: NEAR AI finished GLM 5.3 Flash's reply to a named tool_choice "stop" while it carried the tool call, whole and
	// streamed (2026-11-28); a client that reads the finish reason would end its turn and never run the tool.
	fixes := catalog.Fixes{ToolCallsFinishStop: true}
	return &Route{
		Provider: openaicompat.Provider{Sender: openaicompat.HTTPSender{Endpoint: gateway.Endpoint}, Model: upstreamModel, LimitField: openaicompat.MaxTokens, ContinuousUsage: true, ReasoningKeys: []string{"reasoning_content"}, Fixes: fixes},
		Gateway:  gateway,
		model:    upstreamModel,
		gate:     gate,
		gpu:      gpu,
		relay:    openaicompat.Relay{Endpoint: sealed, Model: upstreamModel, Receipt: openaicompat.ReceiptFromReplyID},
		onBehalf: openaicompat.Provider{Sender: openaicompat.SealedSender{Endpoint: sealed, Sealer: sealer{gate}}, Model: upstreamModel, LimitField: openaicompat.MaxTokens, Fixes: fixes},
	}
}

func (r *Route) WithPerServer(gate PerServerGate) *Route {
	r.perServer = gate
	return r
}

func (*Route) Speaks() *chat.Scheme { return wire.Scheme }

func (r *Route) Check(req *chat.Request) error {
	if req.SealedHex() == 0 {
		return r.relay.Check(req)
	}
	if req.Model != r.model {
		want, err := json.Marshal(r.model)
		if err != nil {
			return err
		}
		return &chat.Mismatch{Field: "model", Want: want}
	}
	return nil
}

func signingKeyOf(sealed chat.E2EE) (SigningKey, error) {
	named := sealed.ModelKey()
	if len(named) != len(SigningKey{}) {
		return SigningKey{}, fmt.Errorf("near: the request names a %d-byte model key, not an ed25519 one", len(named))
	}
	return SigningKey(named), nil
}

func (r *Route) heldKey(sealed chat.E2EE) (SigningKey, error) {
	key, err := signingKeyOf(sealed)
	if err != nil {
		return SigningKey{}, err
	}
	if !r.gate.Holds(key) {
		return SigningKey{}, fmt.Errorf("%w: no verified NEAR report lists model key %s", apierr.ErrUnattested, key)
	}
	return key, nil
}

// why: a server that restarts makes a new key, and a client can read it in a report before this gate's next one, so a key
// the gate doesn't know yet is worth one report before the chat is refused.
func (r *Route) holdServersKey(ctx context.Context, sealed chat.E2EE) error {
	key, err := signingKeyOf(sealed)
	if err != nil {
		return err
	}
	if r.perServer == nil {
		return fmt.Errorf("%w: this route verifies no server's own key", apierr.ErrUnattested)
	}
	if r.perServer.Holds(key) || r.perServer.Reverify(ctx) == nil && r.perServer.Holds(key) {
		return nil
	}
	return fmt.Errorf("%w: no verified NEAR report lists server key %s", apierr.ErrUnattested, key)
}

func (r *Route) relayToServer(ctx context.Context, c chat.Call, sealed chat.E2EE, begin func(chat.Relayed) io.Writer) (chat.Replied, error) {
	if err := r.holdServersKey(ctx, sealed); err != nil {
		return chat.Replied{}, err
	}
	replied, err := r.relay.Relay(ctx, c, sealed, begin)
	if errors.Is(err, errServerKeyStale) {
		r.perServer.Wake()
	}
	return replied, err
}

func (r *Route) Relay(ctx context.Context, c chat.Call, sealed chat.E2EE, begin func(chat.Relayed) io.Writer) (chat.Replied, error) {
	if _, ownKey := sealed.(chat.Enveloped); ownKey {
		return r.relayToServer(ctx, c, sealed, begin)
	}
	key, err := r.heldKey(sealed)
	if err != nil {
		return chat.Replied{}, err
	}
	replied, err := r.relay.Relay(ctx, c, sealed, begin)
	if errors.Is(err, errKeyRotated) {
		r.gate.Forget(key)
	}
	return replied, err
}

func (r *Route) SealPrompt(sealed chat.E2EE, prompt string) (string, error) {
	key, err := r.heldKey(sealed)
	if err != nil {
		return "", err
	}
	if params, ok := sealed.(wire.Params); ok {
		return params.Seal(wire.LabelContent, []byte(prompt))
	}
	return wire.Seal(key[:], []byte(prompt))
}

func (r *Route) OnBehalf() chat.Provider { return &r.onBehalf }

type sealer struct{ gate Gate }

func (s sealer) Seal(call func(openaicompat.Sealing) error) error {
	key, ok := s.gate.Held()
	if !ok {
		return fmt.Errorf("%w: no verified NEAR report lists a model key", apierr.ErrUnattested)
	}
	client, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	// why: NEAR's docs/e2ee.md forbids falling back to an older version, and only version 3 binds each field
	// to the client key, so a relay that swaps it gets fields the model refuses to open.
	err = call(sealing{Params: wire.Params{Client: client, Model: key[:], V3: true}, client: private})
	if errors.Is(err, errKeyRotated) {
		s.gate.Forget(key)
	}
	return err
}

type sealing struct {
	wire.Params
	client ed25519.PrivateKey
}

var _ openaicompat.ToolSealing = sealing{}

func (s sealing) SealContent(_ int, plaintext string) (string, error) {
	return s.Params.Seal(wire.LabelContent, []byte(plaintext))
}

func (s sealing) SealField(label string, plaintext []byte) (string, error) {
	return s.Params.Seal(label, plaintext)
}

func (s sealing) Open(_ string, _ e2ee.ResponseField, sealed string) ([]byte, error) {
	return wire.Open(s.client, sealed)
}

func (r *Route) Attest(ctx context.Context, nonce string) (chat.Attestation, error) {
	return r.attest(ctx, nonce, r.Report)
}

func (r *Route) AttestPerServer(ctx context.Context, nonce string) (chat.Attestation, error) {
	return r.attest(ctx, nonce, r.PerServerReport)
}

func (r *Route) attest(ctx context.Context, nonce string, fetch func(ctx context.Context, model, nonce string) ([]byte, error)) (chat.Attestation, error) {
	bound, err := hex.DecodeString(nonce)
	if err != nil || len(bound) != 32 {
		return chat.Attestation{}, errInvalidNonce
	}
	if !r.gate.Ready() {
		return chat.Attestation{}, apierr.ErrUnattested
	}
	report, err := fetch(ctx, r.model, hex.EncodeToString(bound))
	if err != nil {
		return chat.Attestation{}, err
	}
	judging, cancel := context.WithTimeout(ctx, gpuDeadline)
	defer cancel()
	verdicts, err := json.Marshal(r.gpu(judging, report, attestation.Nonce(bound)))
	if err != nil {
		return chat.Attestation{}, err
	}
	return chat.Attestation{Report: report, BindModel: r.model, GPUVerdicts: verdicts}, nil
}

func (r *Route) Receipt(ctx context.Context, id string) (json.RawMessage, error) {
	if !receiptID.MatchString(id) {
		return nil, errInvalidReceipt
	}
	if !r.gate.Ready() {
		return nil, apierr.ErrUnattested
	}
	signature, err := r.Object(ctx, signaturePath+id+"?signing_algo=ed25519", maxSignature)
	if errors.Is(err, upstream.ErrNotFound) {
		return nil, chat.ErrReceiptNotFound
	}
	return signature, err
}

func (g Gateway) Report(ctx context.Context, model, nonce string) ([]byte, error) {
	query := url.Values{"model": {model}, "nonce": {nonce}, "signing_algo": {"ed25519"}, "include_tls_fingerprint": {"true"}, "provider": {"near"}}
	return g.Object(ctx, reportPath+"?"+query.Encode(), maxReport)
}

// why: NEAR answers this mode 400 when it is asked for the TLS fingerprint too, so the shared-key report alone binds
// the connection.
func (g Gateway) PerServerReport(ctx context.Context, model, nonce string) ([]byte, error) {
	query := url.Values{"model": {model}, "nonce": {nonce}, "signing_algo": {"ed25519"}, "provider": {"near"}, "key_mode": {wire.PerServer}}
	return g.Object(ctx, reportPath+"?"+query.Encode(), maxReport)
}

func refuseSealed(reply upstream.Reply) error {
	if reply.Status == http.StatusConflict && bytes.Contains(reply.Body, []byte(staleServerKey)) {
		return errServerKeyStale
	}
	if reply.Status == http.StatusMisdirectedRequest {
		return errKeyRotated
	}
	return apierr.SanitizedUpstreamError(reply.Status, reply.Body)
}
