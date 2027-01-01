package tee

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"iter"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"morse/backend/internal/aci"
	"morse/backend/internal/attestation"
	"morse/backend/internal/attested"
	"morse/backend/internal/attester"
	"morse/backend/internal/audio"
	"morse/backend/internal/chat"
	"morse/backend/internal/e2ee"
	"morse/backend/internal/e2ee/ehbp"
	"morse/backend/internal/morsetee"
	"morse/backend/internal/near"
	"morse/backend/internal/phala"
	"morse/backend/internal/tinfoil"
)

type Plain interface {
	chat.Attester
	chat.Provider
}

// Transcriber transcribes in the clear over the gate's attested TLS, and attests the model it reaches.
type Transcriber interface {
	chat.Attester
	audio.Transcriber
}

type Gate interface {
	Run(context.Context)
	// Wake asks for a verification soon, as new pins may now admit an endpoint the old ones refused.
	Wake()
	Route(attester.Upstream) chat.VerbatimRoute
	Plain(attester.Upstream) Plain
}

// Transcribing is a gate whose attester Transcribes.
type Transcribing interface {
	Gate
	Transcriber(attester.Upstream) Transcriber
}

type Deps struct {
	Base         *http.Transport
	Unpinned     *http.Client
	Policy       attestation.Policy
	Observe      func(attested.Event)
	Lists        func(tinfoil.ListEvent)
	PhalaServers *PhalaServers
	MorseHosts   []morsetee.HostConfig
	MorseEnabled func() bool
	MorseObserve func(morsetee.Event)
}

type PhalaServers struct {
	Mode       phala.ServerCheck
	OnJudged   func(phala.Judged)
	OnUnserved func(phala.Unserved)
}

// A Vendor builds the gates of one attester, and states what the routes behind them do: the scheme a verbatim
// route relays under, whether its replies have receipts, and whether it lists the attested sessions they cite.
type Vendor interface {
	Scope(attester.Upstream) Scope
	Share(first, next attester.Upstream) error
	NewGate(attester.Upstream, Deps) Gate
	Speaks() *chat.Scheme
	Receipts() bool
	Sessions() bool
}

func Of(v *attester.Vendor) Vendor {
	switch v {
	case attester.Phala:
		return phalaVendor{vendor{v}}
	case attester.Near:
		return nearVendor{vendor{v}}
	case attester.Tinfoil:
		return tinfoilVendor{vendor{v}}
	case attester.Morse:
		return morseVendor{vendor{v}}
	}
	panic(fmt.Sprintf("tee: attester %s has no vendor", v))
}

type Scope struct {
	Vendor *attester.Vendor
	Host   string
	Model  string
}

func (s Scope) String() string {
	parts := []string{s.Vendor.Name, s.Host}
	if s.Model != "" {
		parts = append(parts, s.Model)
	}
	return strings.Join(parts, "/")
}

type vendor struct{ *attester.Vendor }

func (v vendor) Scope(up attester.Upstream) Scope {
	return Scope{Vendor: v.Vendor, Host: up.Host}
}

func (v vendor) Share(first, next attester.Upstream) error {
	if first.APIKey != next.APIKey {
		return fmt.Errorf("share attestation gate %s but name different api keys; a gate attests with one key", v.Scope(next))
	}
	return nil
}

type phalaVendor struct{ vendor }

func (v phalaVendor) NewGate(up attester.Upstream, d Deps) Gate {
	gateway := phala.NewGateway(up.BaseURL, up.APIKey, d.Unpinned)
	keys := &e2eeKeys{now: time.Now}
	var servers *phala.Checker
	if s := d.PhalaServers; s != nil {
		rules := phala.Rules{Policy: d.Policy}
		servers = phala.NewChecker(phala.Watch{Mode: s.Mode, Judge: rules.Judge, Images: attestation.PhalaServerImages, OnJudged: s.OnJudged, OnUnserved: s.OnUnserved}, gateway)
	}
	return phalaGate{TLSGate: attested.NewTLSGate(attested.Config[aci.SPKI]{
		Scope:    v.Scope(up).String(),
		Verifier: phalaVerifier(d.Policy, attestation.PhalaPins, up.Host, keys),
		Fetch: func(ctx context.Context, nonce attestation.Nonce) ([]byte, error) {
			return gateway.Report(ctx, nonce.String())
		},
		Observe: d.Observe,
		Now:     keys.now,
	}, up.Host, d.Base), keys: keys, servers: servers}
}

func phalaVerifier(policy attestation.Policy, pins func() attestation.IdentityPins, host string, keys *e2eeKeys) attested.Verifier[aci.SPKI] {
	return func(ctx context.Context, report []byte, nonce attestation.Nonce) (attestation.Verdicts[aci.SPKI], error) {
		r, err := policy.VerifyPhala(ctx, report, nonce, host)
		if err != nil {
			return attestation.Verdicts[aci.SPKI]{}, err
		}
		verdicts, err := pins().Judge(r)
		if err == nil {
			keys.keep(r)
		}
		return verdicts, err
	}
}

func (phalaVendor) Speaks() *chat.Scheme { return (*phala.Route)(nil).Speaks() }

func (phalaVendor) Receipts() bool { return true }

func (phalaVendor) Sessions() bool { return true }

type phalaGate struct {
	*attested.TLSGate
	keys    *e2eeKeys
	servers *phala.Checker
}

// why: new vendor pins may list a system image the model-server check refused a server for, or drop one it passed.
func (g phalaGate) Wake() {
	g.TLSGate.Wake()
	if g.servers != nil {
		g.servers.Rejudge()
	}
}

func (g phalaGate) Run(ctx context.Context) {
	if g.servers != nil {
		go g.servers.Run(ctx)
	}
	g.TLSGate.Run(ctx)
}

type e2eeKeys struct {
	now        func() time.Time
	mu         sync.Mutex
	byEndpoint map[string]keyset
}

type keyset struct {
	notAfter time.Time
	aci.Keyset
}

func (k *e2eeKeys) keep(r attestation.PhalaReport) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.now()
	maps.DeleteFunc(k.byEndpoint, func(_ string, ks keyset) bool { return !now.Before(ks.notAfter) })
	if k.byEndpoint == nil {
		k.byEndpoint = map[string]keyset{}
	}
	k.byEndpoint[r.Endpoint.ID] = keyset{notAfter: r.Endpoint.NotAfter, Keyset: r.Keyset}
}

func (g phalaGate) Holds(key []byte) bool {
	_, held := g.firstHeld(func(k aci.Key) bool { return bytes.Equal(k.Public, key) })
	return held
}

func (g phalaGate) HeldX25519() (*ecdh.PublicKey, bool) { return g.heldUnder(e2ee.X25519.Algo()) }

func (g phalaGate) HeldX25519V21() (*ecdh.PublicKey, bool) { return g.heldUnder(e2ee.AlgoV21) }

func (g phalaGate) heldUnder(algo string) (*ecdh.PublicKey, bool) {
	held, ok := g.firstHeld(func(k aci.Key) bool { return k.Algo == algo })
	if !ok {
		return nil, false
	}
	key, err := ecdh.X25519().NewPublicKey(held.Public)
	return key, err == nil
}

func (g phalaGate) firstHeld(match func(aci.Key) bool) (aci.Key, bool) {
	for ks := range g.verified() {
		if i := slices.IndexFunc(ks.E2EEKeys, match); i >= 0 {
			return ks.E2EEKeys[i], true
		}
	}
	return aci.Key{}, false
}

func (g phalaGate) Keyset(digest aci.Hash) (aci.Keyset, bool) {
	for ks := range g.verified() {
		if ks.Digest == digest {
			return ks, true
		}
	}
	return aci.Keyset{}, false
}

func (g phalaGate) verified() iter.Seq[aci.Keyset] {
	return func(yield func(aci.Keyset) bool) {
		a := g.Anchor()
		if a == nil {
			return
		}
		g.keys.mu.Lock()
		defer g.keys.mu.Unlock()
		now := g.keys.now()
		for _, id := range slices.Sorted(maps.Keys(a.Endpoints)) {
			ks := g.keys.byEndpoint[id]
			if now.Before(ks.notAfter) && !yield(ks.Keyset) {
				return
			}
		}
	}
}

func (g phalaGate) Route(up attester.Upstream) chat.VerbatimRoute { return g.route(up) }

func (g phalaGate) Plain(up attester.Upstream) Plain { return g.route(up) }

func (g phalaGate) route(up attester.Upstream) *phala.Route {
	return phala.NewChecked(phala.Config{BaseURL: up.BaseURL, Model: up.Model, APIKey: up.APIKey, Clients: phala.Clients{Chats: g.Client(), Objects: g.Unbound()}, Keys: g, Servers: g.servers})
}

type nearVendor struct{ vendor }

func (v nearVendor) Scope(up attester.Upstream) Scope {
	s := v.vendor.Scope(up)
	s.Model = up.Model
	return s
}

func (v nearVendor) NewGate(up attester.Upstream, d Deps) Gate {
	gateway := near.NewGateway(up.BaseURL, up.APIKey, d.Unpinned)
	scope := v.Scope(up).String()
	return nearGate{TLSGate: attested.NewTLSGate(attested.Config[aci.SPKI]{
		Scope:    scope,
		Verifier: nearVerifier(d.Policy, up.Model),
		Fetch: func(ctx context.Context, nonce attestation.Nonce) ([]byte, error) {
			return gateway.Report(ctx, up.Model, nonce.String())
		},
		Observe: d.Observe,
	}, up.Host, d.Base), scope: scope, policy: d.Policy, observe: d.Observe, servers: &nearServers{Gate: attested.NewGate(attested.Config[near.SigningKey]{
		Scope:    scope + "/per-server",
		Verifier: nearServersVerifier(d.Policy.VerifyNearPerServer, attestation.NearPins, up.Model),
		Fetch: func(ctx context.Context, nonce attestation.Nonce) ([]byte, error) {
			return gateway.PerServerReport(ctx, up.Model, nonce.String())
		},
		Observe: d.Observe,
	})}}
}

// why: only a route that takes sealed chats uses these keys. A transcriber's scope never does, and a report asked for
// there would ring as an unpinned scope whenever NEAR has none for its model.
type nearServers struct {
	*attested.Gate[near.SigningKey]
	used atomic.Bool
}

func (nearVendor) Speaks() *chat.Scheme { return (*near.Route)(nil).Speaks() }

func (nearVendor) Receipts() bool { return true }

func (nearVendor) Sessions() bool { return false }

func nearVerifier(policy attestation.Policy, model string) attested.Verifier[aci.SPKI] {
	return func(ctx context.Context, report []byte, nonce attestation.Nonce) (attestation.Verdicts[aci.SPKI], error) {
		r, err := policy.VerifyNear(ctx, report, nonce, model)
		if err != nil {
			return attestation.Verdicts[aci.SPKI]{}, err
		}
		return attestation.NearPins().Judge(r), nil
	}
}

type verifyNearServers func(ctx context.Context, report []byte, nonce attestation.Nonce, model string) (attestation.NearReport, error)

func nearServersVerifier(verify verifyNearServers, pins func() attestation.GatewayModelPins, model string) attested.Verifier[near.SigningKey] {
	return func(ctx context.Context, report []byte, nonce attestation.Nonce) (attestation.Verdicts[near.SigningKey], error) {
		r, err := verify(ctx, report, nonce, model)
		if err != nil {
			return attestation.Verdicts[near.SigningKey]{}, err
		}
		return keyedByServer(pins().Judge(r))
	}
}

func keyedByServer(judged attestation.Verdicts[aci.SPKI]) (attestation.Verdicts[near.SigningKey], error) {
	v := attestation.Verdicts[near.SigningKey]{Refused: judged.Refused}
	for _, e := range judged.Endpoints {
		key, ok := signingKey(e.ID)
		if !ok {
			return attestation.Verdicts[near.SigningKey]{}, fmt.Errorf("%w: %q", attestation.ErrNearSigningKey, e.ID)
		}
		v.Endpoints = append(v.Endpoints, attestation.Judged[near.SigningKey]{
			Endpoint: attestation.Endpoint[near.SigningKey]{ID: e.ID, NotAfter: e.NotAfter, Keys: []near.SigningKey{key}},
			Drift:    e.Drift, Verified: e.Verified,
		})
	}
	return v, nil
}

type nearGate struct {
	*attested.TLSGate
	scope   string
	policy  attestation.Policy
	observe func(attested.Event)
	servers *nearServers
}

func (g nearGate) Run(ctx context.Context) {
	if g.servers.used.Load() {
		go g.servers.Run(ctx)
	}
	g.TLSGate.Run(ctx)
}

func (g nearGate) Wake() {
	g.TLSGate.Wake()
	g.servers.Wake()
}

func (g nearGate) Route(up attester.Upstream) chat.VerbatimRoute {
	g.servers.used.Store(true)
	return g.route(up).WithPerServer(g.servers)
}

func (g nearGate) route(up attester.Upstream) *near.Route {
	return near.New(up.BaseURL, up.Model, up.APIKey, g.Client(), g, g.gpuVerdicts)
}

func (g nearGate) Plain(up attester.Upstream) Plain { return g.route(up) }

func (g nearGate) Transcriber(up attester.Upstream) Transcriber {
	return near.NewTranscriber(up.BaseURL, up.Model, up.APIKey, g.Client(), g, g.gpuVerdicts)
}

func (g nearGate) gpuVerdicts(ctx context.Context, report []byte, nonce attestation.Nonce) map[string]attestation.GPUVerdict {
	verdicts, refused := g.policy.NearGPUVerdicts(ctx, report, nonce)
	if g.observe != nil {
		for _, r := range refused {
			g.observe(attested.Event{Kind: attested.GPUVerdictWithheld, Scope: g.scope, Endpoint: r.EndpointID, Err: r.Err})
		}
	}
	return verdicts
}

func (g nearGate) Forget(k near.SigningKey) { g.TLSGate.Forget(k.String()) }

func (g nearGate) Held() (near.SigningKey, bool) {
	a := g.Anchor()
	if a == nil || len(a.Endpoints) == 0 {
		return near.SigningKey{}, false
	}
	return signingKey(slices.Min(slices.Collect(maps.Keys(a.Endpoints))))
}

func signingKey(endpoint string) (near.SigningKey, bool) {
	raw, err := hex.DecodeString(endpoint)
	if err != nil || len(raw) != len(near.SigningKey{}) {
		return near.SigningKey{}, false
	}
	return near.SigningKey(raw), true
}

func (g nearGate) Holds(k near.SigningKey) bool {
	a := g.Anchor()
	if a == nil {
		return false
	}
	_, ok := a.Endpoints[k.String()]
	return ok
}

// tinfoilVendor's gate verifies one router host's v3 document for the gate's nonce, and pins the route's client
// to the TLS key its report binds. The router signs no receipts.
type tinfoilVendor struct{ vendor }

func (v tinfoilVendor) NewGate(up attester.Upstream, d Deps) Gate {
	gateway := tinfoil.NewGateway(up.BaseURL, up.Host, d.Unpinned).WithIntelPCS(d.Policy)
	var list *tinfoil.List
	hpke := new(atomic.Pointer[[]byte])
	g := attested.NewTLSGate(attested.Config[aci.SPKI]{
		Scope:    v.Scope(up).String(),
		Verifier: checkerVerifier(d.Policy, up.Host, attestation.TinfoilPins, storeSealKey(hpke)),
		Fetch: func(ctx context.Context, nonce attestation.Nonce) ([]byte, error) {
			return gateway.Nonced(ctx, nonce.String())
		},
		Observe: func(ev attested.Event) {
			// why: the event follows the new anchor, so the list's read goes over a client that trusts its key.
			if ev.Kind == attested.Anchored || ev.Kind == attested.Verified {
				list.Verified()
			}
			if d.Observe != nil {
				d.Observe(ev)
			}
		},
	}, up.Host, d.Base)
	list = newRouterList(up, g, d.Lists)
	return tinfoilGate{TLSGate: g, policy: d.Policy, list: list, hpke: hpke}
}

func newRouterList(up attester.Upstream, g *attested.TLSGate, observe func(tinfoil.ListEvent)) *tinfoil.List {
	return tinfoil.NewList(tinfoil.ListConfig{BaseURL: up.BaseURL, Client: g.Client(), Projects: attestation.TinfoilProjects(), Observe: observe})
}

// why: no AMD key signs a simulated router's report, so a simulation builds the TLS gate with its own verifier and
// takes the routes, and the pinned client they use, from here.
func TinfoilGate(g *attested.TLSGate, up attester.Upstream, observe func(tinfoil.ListEvent)) Gate {
	return tinfoilGate{TLSGate: g, list: newRouterList(up, g, observe)}
}

// It reads the active pins on each verification, so a runtime swap reaches the gate.
func tinfoilVerifier(policy attestation.Policy, host string, active func() attestation.RouterPins) attested.Verifier[aci.SPKI] {
	return checkerVerifier(policy, host, active, nil)
}

func checkerVerifier(policy attestation.Policy, host string, active func() attestation.RouterPins, admitted func(attestation.TinfoilReport)) attested.Verifier[aci.SPKI] {
	return func(ctx context.Context, doc []byte, nonce attestation.Nonce) (attestation.Verdicts[aci.SPKI], error) {
		r, err := policy.VerifyTinfoilNonced(ctx, doc, nonce, host)
		if err != nil {
			return attestation.Verdicts[aci.SPKI]{}, err
		}
		v, err := active().Judge(r)
		if err != nil {
			return attestation.Verdicts[aci.SPKI]{}, err
		}
		if len(v.Endpoints) > 0 && admitted != nil {
			admitted(r)
		}
		v.Serve = func(func(string) bool) json.RawMessage { return doc }
		return v, nil
	}
}

// filterVerifier judges the privacy filter's document against the filter's own pins, and fetches no provenance: a
// filter release serves only once a person pins it, after reviewing what its config lets the enclave reach.
func filterVerifier(policy attestation.Policy, host string, pins func() attestation.RouterPins, verified func(attestation.TinfoilReport)) attested.Verifier[aci.SPKI] {
	return func(ctx context.Context, doc []byte, nonce attestation.Nonce) (attestation.Verdicts[aci.SPKI], error) {
		r, err := policy.VerifyTinfoilNonced(ctx, doc, nonce, host)
		if err != nil {
			return attestation.Verdicts[aci.SPKI]{}, err
		}
		r.Provenance = attestation.Provenance{}
		v, err := pins().Judge(r)
		if err != nil {
			return attestation.Verdicts[aci.SPKI]{}, err
		}
		if verified != nil {
			verified(r)
		}
		v.Serve = func(func(string) bool) json.RawMessage { return doc }
		return v, nil
	}
}

func (tinfoilVendor) Speaks() *chat.Scheme { return ehbp.Scheme }

func (tinfoilVendor) Receipts() bool { return false }

func (tinfoilVendor) Sessions() bool { return false }

type tinfoilGate struct {
	*attested.TLSGate
	policy attestation.Policy
	list   *tinfoil.List
	hpke   *atomic.Pointer[[]byte]
}

func (g tinfoilGate) sealKey() ([]byte, bool) {
	if g.hpke != nil && g.Ready() {
		if k := g.hpke.Load(); k != nil {
			return *k, true
		}
	}
	return nil, false
}

func (g tinfoilGate) Run(ctx context.Context) {
	go g.list.Run(ctx)
	g.TLSGate.Run(ctx)
}

func (g tinfoilGate) ReadList(ctx context.Context) error { return g.list.Read(ctx) }

func (g tinfoilGate) SettleList(ctx context.Context) { g.list.Settle(ctx) }

func (g tinfoilGate) Route(up attester.Upstream) chat.VerbatimRoute {
	return tinfoil.New(up.BaseURL, up.Host, up.Model, up.APIKey, g.Client(), g).WithIntelPCS(g.policy)
}

func (g tinfoilGate) Plain(up attester.Upstream) Plain {
	p := tinfoil.NewPlain(up.BaseURL, up.Host, up.Model, up.APIKey, g.Client(), g).WithList(g.list)
	if g.hpke != nil {
		return p.WithSeal(g.sealKey)
	}
	return p
}

// PrivacyFilter is the Privacy Veil's filter: Tinfoil's privacy filter enclave, verified against its own pins, which
// name its host, and reached over TLS pinned to the key its report binds. Run keeps its report fresh.
type PrivacyFilter struct {
	*attested.TLSGate
	*tinfoil.Filter
	scope string
	// why: each request's body is sealed to the attested HPKE key (X-Wing when hpke-pq is attested, X25519 otherwise).
	hpke atomic.Pointer[[]byte]
}

func (f *PrivacyFilter) sealKey() ([]byte, bool) {
	if k := f.hpke.Load(); k != nil && f.Ready() {
		return *k, true
	}
	return nil, false
}

func storeSealKey(dst *atomic.Pointer[[]byte]) func(attestation.TinfoilReport) {
	return func(r attestation.TinfoilReport) {
		key := r.SealKey()
		dst.Store(&key)
	}
}

func NewPrivacyFilter(apiKey string, d Deps) *PrivacyFilter {
	host := attestation.TinfoilFilterPins().Hosts[0]
	baseURL := "https://" + host
	gateway := tinfoil.NewGateway(baseURL, host, d.Unpinned).WithIntelPCS(d.Policy)
	pf := &PrivacyFilter{scope: attester.Tinfoil.Name + "/" + host}
	pf.TLSGate = attested.NewTLSGate(attested.Config[aci.SPKI]{
		Scope:    pf.scope,
		Verifier: filterVerifier(d.Policy, host, attestation.TinfoilFilterPins, storeSealKey(&pf.hpke)),
		Fetch: func(ctx context.Context, nonce attestation.Nonce) ([]byte, error) {
			return gateway.Nonced(ctx, nonce.String())
		},
		Observe: d.Observe,
	}, host, d.Base)
	pf.Filter = tinfoil.NewFilter(baseURL, apiKey, pf.Client(), tinfoilGate{TLSGate: pf.TLSGate, policy: d.Policy}, pf.sealKey)
	return pf
}

// Scope names the filter's gate in the worker's log.
func (f *PrivacyFilter) Scope() string { return f.scope }

type PromptChecker struct {
	*attested.TLSGate
	*tinfoil.PromptChecker
	scope string
	hpke  atomic.Pointer[[]byte]
}

func (c *PromptChecker) sealKey() ([]byte, bool) {
	if k := c.hpke.Load(); k != nil && c.Ready() {
		return *k, true
	}
	return nil, false
}

func NewPromptChecker(apiKey, model string, d Deps) *PromptChecker {
	host := attestation.TinfoilPins().Hosts[0]
	baseURL := "https://" + host
	gateway := tinfoil.NewGateway(baseURL, host, d.Unpinned).WithIntelPCS(d.Policy)
	pc := &PromptChecker{scope: attester.Tinfoil.Name + "/" + host + "/" + model}
	pc.TLSGate = attested.NewTLSGate(attested.Config[aci.SPKI]{
		Scope:    pc.scope,
		Verifier: checkerVerifier(d.Policy, host, attestation.TinfoilPins, storeSealKey(&pc.hpke)),
		Fetch: func(ctx context.Context, nonce attestation.Nonce) ([]byte, error) {
			return gateway.Nonced(ctx, nonce.String())
		},
		Observe: d.Observe,
	}, host, d.Base)
	pc.PromptChecker = tinfoil.NewPromptChecker(baseURL, apiKey, model, pc.Client(), tinfoilGate{TLSGate: pc.TLSGate, policy: d.Policy}, pc.sealKey)
	return pc
}

func (c *PromptChecker) Scope() string { return c.scope }
