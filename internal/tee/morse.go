package tee

import (
	"context"
	"net/http"

	"morse/backend/internal/attester"
	"morse/backend/internal/chat"
	"morse/backend/internal/e2ee/ehbp"
	"morse/backend/internal/morsetee"
)

type morseVendor struct{ vendor }

func (v morseVendor) NewGate(up attester.Upstream, d Deps) Gate {
	hosts := d.MorseHosts
	if len(hosts) == 0 && up.BaseURL != "" {
		hosts = []morsetee.HostConfig{{
			ID:      up.Host,
			BaseURL: up.BaseURL,
			APIKey:  up.APIKey,
			Tier:    morsetee.HostTierAttestedTEE,
		}}
	}
	pool, err := morsetee.NewPool(morsetee.PoolConfig{
		Hosts:   hosts,
		Enabled: d.MorseEnabled,
		HTTP:    d.Unpinned,
		Policy:  d.Policy,
		Observe: d.MorseObserve,
	})
	if err != nil {
		panic(err)
	}
	return morseGate{pool: pool, client: d.Unpinned}
}

func (morseVendor) Speaks() *chat.Scheme { return ehbp.Scheme }

func (morseVendor) Receipts() bool { return false }

func (morseVendor) Sessions() bool { return false }

type morseGate struct {
	pool   *morsetee.Pool
	client *http.Client
}

func (g morseGate) Run(ctx context.Context) {
	g.pool.Run(ctx)
}

func (g morseGate) Wake() {
	g.pool.Wake()
}

func (g morseGate) Route(up attester.Upstream) chat.VerbatimRoute {
	return morsetee.NewRoute(g.pool, up.Model, g.client)
}

func (g morseGate) Plain(up attester.Upstream) Plain {
	return morsetee.NewPlain(g.pool, up.Model, g.client)
}

func MorseGate(pool *morsetee.Pool, client *http.Client) Gate {
	return morseGate{pool: pool, client: client}
}
