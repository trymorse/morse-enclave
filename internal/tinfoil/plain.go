package tinfoil

import (
	"bytes"
	"context"
	"errors"
	"net/http"

	"morse/backend/internal/apierr"
	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
	"morse/backend/internal/e2ee/ehbp"
	"morse/backend/internal/openaicompat"
	"morse/backend/internal/upstream"
)

// why: Tinfoil's API-key chats seal every request body to the router's attested HPKE key (X-Wing when hpke-pq is
// attested, X25519 otherwise) over the gate's pinned TLS; nil sealTo sends in the clear for stand-in simulations.
type Plain struct {
	openaicompat.Provider
	route    *Route
	endpoint upstream.Endpoint
	sealTo   func() ([]byte, bool)
}

var (
	_ chat.Provider = (*Plain)(nil)
	_ chat.Attester = (*Plain)(nil)
)

func NewPlain(baseURL, host, upstreamModel, apiKey string, pinned *http.Client, gate Gate) *Plain {
	route := New(baseURL, host, upstreamModel, apiKey, pinned, gate)
	endpoint := route.endpoint
	// why: the sealed route's refusals are about the seal, which a plain body has none of.
	endpoint.Refuse = nil
	// why: Tinfoil finished DeepSeek V4.1 Flash's reply to a named tool_choice "stop" while it carried the tool call
	// (2026-11-29); a client that reads the finish reason would end its turn and never run the tool.
	fixes := catalog.Fixes{ToolCallsFinishStop: true}
	return &Plain{
		Provider: openaicompat.Provider{Sender: openaicompat.HTTPSender{Endpoint: endpoint}, Model: upstreamModel, LimitField: openaicompat.MaxTokens, ContinuousUsage: true, ReasoningKeys: []string{"reasoning"}, Fixes: fixes, SendsCacheSecret: true},
		route:    route,
		endpoint: endpoint,
	}
}

func (p *Plain) sender() openaicompat.Sender {
	if p.sealTo == nil {
		return openaicompat.HTTPSender{Endpoint: p.endpoint}
	}
	return sealedChatSender{endpoint: p.endpoint, gate: p.route.gate, model: p.Model, sealTo: p.sealTo}
}

func (p *Plain) WithSeal(sealTo func() ([]byte, bool)) *Plain {
	p.sealTo = sealTo
	p.Sender = p.sender()
	return p
}

func (p *Plain) WithList(l *List) *Plain {
	p.endpoint.HTTP = l.Client(p.endpoint.HTTP, p.Model)
	p.Sender = p.sender()
	return p
}

func (p *Plain) Attest(ctx context.Context, nonce string) (chat.Attestation, error) {
	return p.route.Attest(ctx, nonce)
}

func (p *Plain) AttestV3(ctx context.Context, nonce string, code bool) (chat.Attestation, error) {
	return p.route.AttestV3(ctx, nonce, code)
}

type sealedChatSender struct {
	endpoint upstream.Endpoint
	gate     Gate
	model    string
	sealTo   func() ([]byte, bool)
}

var _ openaicompat.Sender = sealedChatSender{}

func (s sealedChatSender) ehbpSender(header http.Header) (openaicompat.EHBPSender, http.Header, error) {
	if !s.gate.Ready() {
		return openaicompat.EHBPSender{}, nil, apierr.ErrUnattested
	}
	key, ok := s.sealTo()
	if !ok {
		return openaicompat.EHBPSender{}, nil, apierr.ErrUnattested
	}
	h := header.Clone()
	if h == nil {
		h = http.Header{}
	}
	h.Set(ehbp.HeaderModel, s.model)
	e := s.endpoint
	e.Refuse = refuseSealed
	return openaicompat.EHBPSender{
		Endpoint: e,
		To:       key,
		RefreshKey: func(_ context.Context, rejected []byte) ([]byte, error) {
			if fresh, ok := s.sealTo(); ok && !bytes.Equal(fresh, rejected) {
				return fresh, nil
			}
			return nil, errKeyStale
		},
	}, h, nil
}

func (s sealedChatSender) Stream(ctx context.Context, body []byte, header http.Header, each func(data []byte) (bool, error)) error {
	sender, h, err := s.ehbpSender(header)
	if err != nil {
		return err
	}
	err = sender.Stream(ctx, body, h, each)
	if errors.Is(err, errKeyStale) {
		s.gate.Wake()
	}
	return err
}

func (s sealedChatSender) Complete(ctx context.Context, body []byte, header http.Header) ([]byte, error) {
	sender, h, err := s.ehbpSender(header)
	if err != nil {
		return nil, err
	}
	got, err := sender.Complete(ctx, body, h)
	if errors.Is(err, errKeyStale) {
		s.gate.Wake()
	}
	return got, err
}
