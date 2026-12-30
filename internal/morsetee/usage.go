package morsetee

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"time"

	"morse/backend/internal/chat"
	"morse/backend/internal/e2ee/ehbp"
	"morse/backend/internal/morseusage"
	"morse/backend/internal/upstream"
)

const usageWait = 6 * time.Second

type sealedExchange struct {
	host   HostSnapshot
	bounds morseusage.Bounds
}

func (r *Route) exchangeOf(host HostSnapshot, params ehbp.XWingParams, limit int, nonceHex string) sealedExchange {
	nonce, _ := ehbp.LowerHex(nonceHex, sha256.Size)
	x := morseusage.Exchange{Request: morseusage.RequestOf(params.Encapsulated[:]), Model: r.model}
	copy(x.Reply[:], nonce)
	return sealedExchange{host: host, bounds: morseusage.Bounds{Exchange: x, MaxCompletion: limit}}
}

// why: a reply cut on its way never delivers its trailer, so its count is asked for by the reply's own nonce, on a
// context the leaving caller can't end.
func (r *Route) settle(ctx context.Context, x sealedExchange, resp *http.Response) chat.Usage {
	for _, value := range [...]string{resp.Trailer.Get(morseusage.Header), resp.Header.Get(morseusage.Header)} {
		if usage, ok := x.read(value); ok {
			return usage
		}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), usageWait)
	defer cancel()
	asked, err := r.endpointFor(x.host.Config).Open(ctx, upstream.Request{
		Method: http.MethodGet,
		Path:   morseusage.Path + hex.EncodeToString(x.bounds.Reply[:]),
	})
	if err != nil {
		return chat.Usage{}
	}
	defer asked.Body.Close()
	usage, _ := x.read(asked.Header.Get(morseusage.Header))
	return usage
}

func (x sealedExchange) read(value string) (chat.Usage, bool) {
	counted, err := morseusage.Verify(value, x.host.State.UsageKey.Public(), x.bounds)
	if err != nil {
		return chat.Usage{}, false
	}
	return chat.Usage{PromptTokens: counted.Prompt, CompletionTokens: counted.Completion, CachedPromptTokens: counted.Cached}, true
}
