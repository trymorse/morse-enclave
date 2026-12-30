package morsetee

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"morse/backend/internal/apierr"
	"morse/backend/internal/attestation"
	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
	"morse/backend/internal/e2ee/ehbp"
	"morse/backend/internal/openaicompat"
	"morse/backend/internal/openaihosts"
	"morse/backend/internal/upstream"
)

const (
	HeaderCacheSalt = "X-Morse-Cache-Salt"
	HeaderBootKey   = "X-Morse-Boot-Key"
	attestFormat    = "morse/v1"
)

var (
	errInvalidNonce = &chat.InvalidNonce{Form: "64 lowercase hexadecimal characters"}
	errNoPrompt     = errors.New("morsetee: a request sealed whole takes no prompt from the proxy")
)

type Route struct {
	pool   *Pool
	model  string
	client *http.Client
}

var _ chat.VerbatimRoute = (*Route)(nil)

func NewRoute(pool *Pool, upstreamModel string, client *http.Client) *Route {
	if client == nil {
		client = http.DefaultClient
	}
	return &Route{pool: pool, model: upstreamModel, client: client}
}

func (*Route) Speaks() *chat.Scheme { return ehbp.Scheme }

func (r *Route) Check(req *chat.Request) error {
	if req.Model != r.model {
		want, _ := json.Marshal(r.model)
		return &chat.Mismatch{Field: "model", Want: want}
	}
	return nil
}

func (r *Route) Attest(ctx context.Context, nonceHex string) (chat.Attestation, error) {
	nonce, err := parseNonceHex(nonceHex)
	if err != nil {
		return chat.Attestation{}, err
	}
	snap, err := r.pool.Pick()
	if err != nil {
		return chat.Attestation{}, apierr.ErrUnattested
	}
	raw, err := r.pool.fetch(ctx, snap.Config, nonce)
	if err != nil {
		return chat.Attestation{}, apierr.ErrUnattested
	}
	if _, err := r.pool.verify(ctx, snap.Config, raw, nonce); err != nil {
		return chat.Attestation{}, apierr.ErrUnattested
	}
	return chat.Attestation{Report: json.RawMessage(raw)}, nil
}

func (r *Route) Relay(ctx context.Context, c chat.Call, sealed chat.E2EE, begin func(chat.Relayed) io.Writer) (chat.Replied, error) {
	snap, err := r.pickSealedHost(sealed)
	if err != nil {
		return chat.Replied{}, apierr.ErrUnattested
	}
	header := http.Header{
		"Accept":                   {"text/event-stream"},
		"Content-Type":             {"application/json"},
		ehbp.HeaderModel:           {r.model},
		ehbp.HeaderMaxOutput:       {strconv.Itoa(c.OutputLimit)},
		ehbp.HeaderCompletionCount: {"1"},
		ehbp.HeaderRequestUsage:    {"true"},
	}
	if c.CacheSalt != "" {
		header.Set(HeaderCacheSalt, c.CacheSalt)
	}
	sealed.Forward(header.Set)
	ep := r.endpointFor(snap.Config)
	resp, err := ep.Open(ctx, upstream.Request{
		Method: http.MethodPost,
		Path:   openaicompat.ChatCompletionsPath,
		Header: header,
		Body:   c.Verbatim(),
	})
	if isKeyChanged(err) {
		r.pool.Wake()
	}
	if err != nil {
		return chat.Replied{}, err
	}
	defer resp.Body.Close()
	if err := sealed.Confirm(resp.Header.Get); err != nil {
		return chat.Replied{}, err
	}
	w := begin(chat.Relayed{
		ContentType: resp.Header.Get("Content-Type"),
		Headers:     []chat.Header{{Name: ehbp.HeaderResponseNonce, Value: resp.Header.Get(ehbp.HeaderResponseNonce)}},
	})
	tokens := 0
	frames, err := ehbp.Frames(resp.Body, ehbp.MaxFrame, func(frame []byte) error {
		tokens += ehbp.FrameTokens(len(frame))
		_, writeErr := w.Write(frame)
		return writeErr
	})
	return chat.Replied{Events: frames, Tokens: min(tokens, max(c.OutputLimit, 1))}, err
}

func (r *Route) pickSealedHost(sealed chat.E2EE) (HostSnapshot, error) {
	if sealed != nil {
		var bootKeyHex string
		sealed.Forward(func(name, value string) {
			if strings.EqualFold(name, HeaderBootKey) {
				bootKeyHex = value
			}
		})
		if bootKeyHex != "" {
			key, err := parseBootKeyHex(bootKeyHex)
			if err != nil {
				return HostSnapshot{}, err
			}
			return r.pool.PickByKey(key)
		}
	}
	return r.pool.Pick()
}

func (*Route) Receipt(_ context.Context, _ string) (json.RawMessage, error) {
	return nil, chat.ErrReceiptNotFound
}

func (*Route) SealPrompt(_ chat.E2EE, _ string) (string, error) {
	return "", errNoPrompt
}

func (r *Route) OnBehalf() chat.Provider {
	return NewPlain(r.pool, r.model, r.client)
}

func (r *Route) endpointFor(cfg HostConfig) upstream.Endpoint {
	return upstream.Endpoint{
		BaseURL: cfg.BaseURL,
		Auth:    upstream.Bearer(cfg.APIKey),
		HTTP:    r.client,
		Refuse:  openaihosts.HostedRefusal,
	}
}

type Plain struct {
	pool   *Pool
	model  string
	client *http.Client
	route  *Route
}

var (
	_ chat.Provider = (*Plain)(nil)
	_ chat.Attester = (*Plain)(nil)
)

func NewPlain(pool *Pool, upstreamModel string, client *http.Client) *Plain {
	if client == nil {
		client = http.DefaultClient
	}
	return &Plain{
		pool:   pool,
		model:  upstreamModel,
		client: client,
		route:  NewRoute(pool, upstreamModel, client),
	}
}

func (p *Plain) Attest(ctx context.Context, nonce string) (chat.Attestation, error) {
	return p.route.Attest(ctx, nonce)
}

func (p *Plain) Stream(ctx context.Context, c chat.Call, emit func(chat.Chunk) error) (chat.Usage, error) {
	provider, err := p.providerFor(c.CacheSalt)
	if err != nil {
		return chat.Usage{}, err
	}
	return provider.Stream(ctx, c, emit)
}

func (p *Plain) Complete(ctx context.Context, c chat.Call) (chat.Chunk, chat.Usage, error) {
	provider, err := p.providerFor(c.CacheSalt)
	if err != nil {
		return chat.Chunk{}, chat.Usage{}, err
	}
	return provider.Complete(ctx, c)
}

type cacheSaltSender struct {
	inner openaicompat.Sender
	salt  string
}

func (s cacheSaltSender) Stream(ctx context.Context, body []byte, header http.Header, each func(data []byte) (bool, error)) error {
	return s.inner.Stream(ctx, body, s.withSalt(header), each)
}

func (s cacheSaltSender) Complete(ctx context.Context, body []byte, header http.Header) ([]byte, error) {
	return s.inner.Complete(ctx, body, s.withSalt(header))
}

func (s cacheSaltSender) withSalt(header http.Header) http.Header {
	if s.salt == "" {
		return header
	}
	cloned := header.Clone()
	if cloned == nil {
		cloned = http.Header{}
	}
	cloned.Set(HeaderCacheSalt, s.salt)
	return cloned
}

func (p *Plain) providerFor(cacheSalt string) (openaicompat.Provider, error) {
	snap, err := p.pool.Pick()
	if err != nil {
		return openaicompat.Provider{}, apierr.ErrUnattested
	}
	ep := p.route.endpointFor(snap.Config)
	var sender openaicompat.Sender = openaicompat.EHBPSender{
		Endpoint: ep,
		To:       snap.State.BootKey[:],
		RefreshKey: func(rctx context.Context, rejected []byte) ([]byte, error) {
			return p.pool.RefreshAfterKeyChange(rctx, snap.Config.ID, rejected)
		},
	}
	if cacheSalt != "" {
		sender = cacheSaltSender{inner: sender, salt: cacheSalt}
	}
	return openaicompat.Provider{
		Sender:          sender,
		Model:           p.model,
		LimitField:      openaicompat.MaxTokens,
		ContinuousUsage: true,
		ReasoningKeys:   []string{"reasoning", "reasoning_content"},
		Fixes:           catalog.Fixes{},
	}, nil
}

func isKeyChanged(err error) bool {
	var changed interface{ KeyChanged() bool }
	return errors.As(err, &changed) && changed.KeyChanged()
}

func parseNonceHex(raw string) (attestation.Nonce, error) {
	if len(raw) != 64 || raw != strings.ToLower(raw) {
		return attestation.Nonce{}, errInvalidNonce
	}
	var out attestation.Nonce
	if _, err := hex.Decode(out[:], []byte(raw)); err != nil {
		return attestation.Nonce{}, errInvalidNonce
	}
	return out, nil
}

func parseBootKeyHex(raw string) (attestation.MorseXWingKey, error) {
	var out attestation.MorseXWingKey
	if len(raw) != len(out)*2 {
		return out, attestation.ErrMorseKey
	}
	if _, err := hex.Decode(out[:], []byte(raw)); err != nil {
		return out, attestation.ErrMorseKey
	}
	return out, nil
}

func AttestFormat() string { return attestFormat }
