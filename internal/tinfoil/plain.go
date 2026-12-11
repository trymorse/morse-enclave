package tinfoil

import (
	"context"
	"net/http"

	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
	"morse/backend/internal/openaicompat"
	"morse/backend/internal/upstream"
)

// why: Tinfoil's TLS connection ends inside its router's enclave, which reads a plain request and passes it to the
// model, so the gate's pinned client is what keeps the request from anyone else.
type Plain struct {
	openaicompat.Provider
	route    *Route
	endpoint upstream.Endpoint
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
		Provider: openaicompat.Provider{Sender: openaicompat.HTTPSender{Endpoint: endpoint}, Model: upstreamModel, LimitField: openaicompat.MaxTokens, ContinuousUsage: true, ReasoningKeys: []string{"reasoning"}, Fixes: fixes},
		route:    route,
		endpoint: endpoint,
	}
}

func (p *Plain) WithList(l *List) *Plain {
	endpoint := p.endpoint
	endpoint.HTTP = l.Client(endpoint.HTTP, p.Model)
	p.Sender = openaicompat.HTTPSender{Endpoint: endpoint}
	return p
}

func (p *Plain) Attest(ctx context.Context, nonce string) (chat.Attestation, error) {
	return p.route.Attest(ctx, nonce)
}

func (p *Plain) AttestV3(ctx context.Context, nonce string, code bool) (chat.Attestation, error) {
	return p.route.AttestV3(ctx, nonce, code)
}
