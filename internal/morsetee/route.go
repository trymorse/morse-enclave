package morsetee

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"morse/backend/internal/apierr"
	"morse/backend/internal/attestation"
	"morse/backend/internal/capped"
	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
	"morse/backend/internal/e2ee/ehbp"
	"morse/backend/internal/morseusage"
	"morse/backend/internal/openaicompat"
	"morse/backend/internal/openaihosts"
	"morse/backend/internal/upstream"
)

const (
	HeaderCacheSalt     = "X-Morse-Cache-Salt"
	attestFormat        = "morse/v2"
	maxHostReceiptBytes = 64 << 10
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

func (*Route) Speaks() *chat.Scheme { return ehbp.XWingScheme }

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
	report, err := r.pool.verify(ctx, snap.Config, raw, nonce)
	if err != nil {
		return chat.Attestation{}, apierr.ErrUnattested
	}
	host := report.EHBPPublicKey.Digest()
	verdicts, err := json.Marshal(map[string]attestation.GPUVerdict{hex.EncodeToString(host[:]): report.GPUVerdict})
	if err != nil {
		return chat.Attestation{}, err
	}
	return chat.Attestation{Report: json.RawMessage(raw), BindModel: r.model, GPUVerdicts: verdicts, AMDCollateral: amdCollateral(report.Guest)}, nil
}

func amdCollateral(guest attestation.MorseGuest) *chat.AMDCollateral {
	switch g := guest.(type) {
	case attestation.MorseSNPGuest:
		return &chat.AMDCollateral{VCEK: g.VCEK, CRL: g.CRL}
	case attestation.MorseTDXGuest:
		return nil
	default:
		panic(fmt.Sprintf("morsetee: unhandled MorseGuest %T", guest))
	}
}

func (r *Route) Relay(ctx context.Context, c chat.Call, sealed chat.E2EE, begin func(chat.Relayed) io.Writer) (chat.Replied, error) {
	params, ok := sealed.(ehbp.XWingParams)
	if !ok {
		return chat.Replied{}, apierr.ErrUnattested
	}
	snap, err := r.pool.PickByKey(params.HostKey)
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
	nonceHex := resp.Header.Get(ehbp.HeaderResponseNonce)
	headers := []chat.Header{{Name: ehbp.HeaderResponseNonce, Value: nonceHex}}
	if nonceBytes, ok := ehbp.LowerHex(nonceHex, sha256.Size); ok {
		r.pool.RememberReply([sha256.Size]byte(nonceBytes), snap.Config.ID)
		headers = append(headers, chat.Header{Name: chat.HeaderReceiptID, Value: nonceHex})
	}
	w := begin(chat.Relayed{
		ContentType: resp.Header.Get("Content-Type"),
		Headers:     headers,
	})
	tokens := 0
	frames, err := ehbp.Frames(resp.Body, ehbp.MaxFrame, func(frame []byte) error {
		tokens += ehbp.FrameTokens(len(frame))
		_, writeErr := w.Write(frame)
		return writeErr
	})
	replied := chat.Replied{Events: frames, Tokens: min(tokens, max(c.OutputLimit, 1))}
	if !errors.Is(err, chat.ErrSealBroken) {
		replied.Usage = r.settle(ctx, r.exchangeOf(snap, params, c.OutputLimit, nonceHex), resp)
	}
	return replied, err
}

func (r *Route) Receipt(ctx context.Context, id string) (json.RawMessage, error) {
	reply, ok := ehbp.LowerHex(id, sha256.Size)
	if !ok {
		return nil, &chat.InvalidReceiptID{Form: "64 lowercase hexadecimal characters"}
	}
	hosts := r.pool.ReceiptHosts([sha256.Size]byte(reply))
	if len(hosts) == 0 {
		return nil, apierr.ErrUnattested
	}
	var lastErr error
	for _, cfg := range hosts {
		raw, found, err := r.fetchReceipt(ctx, cfg, id)
		if err != nil {
			lastErr = err
			continue
		}
		if found {
			return raw, nil
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, chat.ErrReceiptNotFound
}

func (r *Route) fetchReceipt(ctx context.Context, cfg HostConfig, id string) (json.RawMessage, bool, error) {
	resp, err := r.endpointFor(cfg).Open(ctx, upstream.Request{
		Method: http.MethodGet,
		Path:   morseusage.ReceiptPath + id,
	})
	if err != nil {
		if refused, ok := errors.AsType[upstream.Refused](err); ok && refused.Status == http.StatusNotFound {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer resp.Body.Close()
	body, err := capped.ReadAll(resp.Body, maxHostReceiptBytes)
	if err != nil || !json.Valid(body) {
		return nil, false, errors.New("morsetee: host returned an unreadable receipt")
	}
	return json.RawMessage(body), true, nil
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
	c.CompressRequest = false
	provider, err := p.providerFor(c.CacheSalt)
	if err != nil {
		return chat.Usage{}, err
	}
	return provider.Stream(ctx, c, emit)
}

func (p *Plain) Complete(ctx context.Context, c chat.Call) (chat.Chunk, chat.Usage, error) {
	c.CompressRequest = false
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

func AttestFormat() string { return attestFormat }
