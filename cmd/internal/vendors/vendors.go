package vendors

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"morse/backend/internal/anthropic"
	"morse/backend/internal/attester"
	"morse/backend/internal/audio"
	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
	"morse/backend/internal/completions"
	"morse/backend/internal/fal"
	"morse/backend/internal/gemini"
	"morse/backend/internal/keypool"
	"morse/backend/internal/media"
	"morse/backend/internal/openaicompat"
	"morse/backend/internal/openaihosts"
	"morse/backend/internal/openaiimages"
	"morse/backend/internal/openairesponses"
	"morse/backend/internal/parallel"
	"morse/backend/internal/phala"
	"morse/backend/internal/podpins"
	"morse/backend/internal/productimage"
	"morse/backend/internal/routes"
	"morse/backend/internal/runware"
	"morse/backend/internal/speech"
	"morse/backend/internal/spicyapi"
	"morse/backend/internal/tee"
	"morse/backend/internal/tokenizer"
	"morse/backend/internal/upstream"
	"morse/backend/internal/web"
	"morse/backend/internal/worker"
	"morse/backend/internal/xai"
)

const (
	maxIdleConnsPerHost = 64
	// why: Go's default 90 s drop made a send after a pause pay a new TCP and TLS handshake through the
	// enclave's egress; a vendor that closes an idle connection sooner tells the transport, which dials afresh.
	idleConnTimeout = 15 * time.Minute
	// why: a free HTTP/2 PING on a quiet connection finds one the path dropped silently, which the longer idle
	// keep would otherwise hand a request that then waits out upstream.HeaderWait or its endpoint's AnswerWait.
	sendPingTimeout = 30 * time.Second
	pingTimeout     = 10 * time.Second
)

func NewClient() (*http.Transport, *http.Client) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = upstream.HeaderWait
	transport.MaxIdleConnsPerHost = maxIdleConnsPerHost
	transport.IdleConnTimeout = idleConnTimeout
	transport.ReadBufferSize = upstream.TrailerRoom
	transport.HTTP2 = &http.HTTP2Config{SendPingTimeout: sendPingTimeout, PingTimeout: pingTimeout}
	return transport, &http.Client{Transport: transport}
}

type Deps struct {
	Client              *http.Client
	Gates               *Gates
	Pools               map[string]*keypool.Pool
	OnResearchUnwrapped func()
	Pods                *podpins.Table
}

func (d Deps) poolFor(rt routes.Route) *keypool.Pool {
	if d.Pools == nil || rt.APIKeyEnv == "" {
		return nil
	}
	return d.Pools[rt.APIKeyEnv]
}

func (d Deps) keysFor(rt routes.Route, primary string) (*keypool.Pool, []string) {
	pool := d.poolFor(rt)
	if pool == nil || pool.Len() <= 1 {
		return nil, []string{primary}
	}
	slots := pool.Slots()
	keys := make([]string, len(slots))
	for i, s := range slots {
		keys[i] = s.Value
	}
	return pool, keys
}

type builder[S routes.Serves] func(rt routes.Route, s S, key string, d Deps) (worker.Serving, error)

type build func(rt routes.Route, key string, d Deps) (worker.Serving, error)

func erase[S routes.Serves](b builder[S]) build {
	return func(rt routes.Route, key string, d Deps) (worker.Serving, error) { return b(rt, rt.Serves.(S), key, d) }
}

var chatProviders = withOpenAIHosts(map[routes.Provider]newChatProvider{
	routes.ProviderOpenAI:          openAIProvider,
	routes.ProviderOpenAIResponses: translating(openairesponses.New),
	routes.ProviderAnthropic:       translating(anthropic.New),
	routes.ProviderGemini:          translating(gemini.NewChat),
	routes.ProviderXAI:             xaiProvider,
})

var openAIHosts = func() map[routes.Provider]openaihosts.Host {
	m := map[routes.Provider]openaihosts.Host{}
	for _, h := range openaihosts.Hosts() {
		p, err := routes.ParseProvider(h.Name)
		if err != nil {
			panic(err)
		}
		m[p] = h
	}
	return m
}()

func withOpenAIHosts(m map[routes.Provider]newChatProvider) map[routes.Provider]newChatProvider {
	for p := range openAIHosts {
		m[p] = openAIHostProvider
	}
	return m
}

var builders = withChat(map[routes.Provider]map[catalog.Kind]build{
	routes.ProviderOpenAI:       {catalog.KindTranscription: erase(openAITranscription)},
	routes.ProviderDeepInfra:    {catalog.KindSpeech: erase(openAISpeech)},
	routes.ProviderGemini:       {catalog.KindImage: erase(imagesBy(gemini.NewImages))},
	routes.ProviderXAI:          {catalog.KindImage: erase(imagesBy(xai.NewImages)), catalog.KindVideo: erase(videosBy(xai.NewVideos))},
	routes.ProviderRunware:      {catalog.KindImage: erase(imagesBy(runware.NewImages)), catalog.KindVideo: erase(videosBy(runware.NewVideos))},
	routes.ProviderFal:          {catalog.KindImage: erase(imagesBy(fal.NewImages)), catalog.KindVideo: erase(videosBy(fal.NewVideos))},
	routes.ProviderOpenAIImages: {catalog.KindImage: erase(imagesBy(openaiimages.NewImages))},
	routes.ProviderSpicyAPI:     {catalog.KindImage: erase(imagesBy(spicyapi.NewImages)), catalog.KindVideo: erase(videosBy(spicyapi.NewVideos))},
	routes.ProviderParallel: {
		catalog.KindSearch:   erase(parallelSearch),
		catalog.KindFetch:    erase(parallelFetch),
		catalog.KindResearch: erase(parallelResearch),
	},
})

func withChat(m map[routes.Provider]map[catalog.Kind]build) map[routes.Provider]map[catalog.Kind]build {
	for p, newProvider := range chatProviders {
		if m[p] == nil {
			m[p] = map[catalog.Kind]build{}
		}
		m[p][catalog.KindChat] = erase(chatBy(newProvider))
	}
	return m
}

func ChatProvider(rt routes.Route, key string, client *http.Client) (chat.Provider, error) {
	if up, attested := rt.Upstream.(routes.Attested); attested {
		if up.Attester != attester.Phala {
			return nil, fmt.Errorf("route %q: a probe sends %s no plaintext chat", rt.Model, up.Attester.Name)
		}
		return phala.New(rt.BaseURL, rt.UpstreamModel, key, phala.Clients{Chats: client, Objects: client}, nil), nil
	}
	c, isChat := routes.ChatOf(rt.Serves)
	newProvider := chatProviders[rt.Upstream.(routes.Vendor).Provider]
	if !isChat || newProvider == nil {
		return nil, fmt.Errorf("route %q is no chat route a provider serves", rt.Model)
	}
	return newProvider(rt, c, key, Deps{Client: client}), nil
}

func Endpoint(rt routes.Route, key string, client *http.Client) upstream.Endpoint {
	return openAIHostOf(rt).Endpoint(rt.BaseURL, key, client)
}

func TakesSeed(rt routes.Route) bool { return openAIHostOf(rt).TakesSeed() }

var outputFloors = map[routes.Provider]int{routes.ProviderOpenAIResponses: openairesponses.MinOutputTokens}

// why: the proxy bounds a chat's completion by the output limit its adapter sends, which is never under this floor.
func OutputFloor(rt routes.Route) int {
	v, _ := rt.Upstream.(routes.Vendor)
	return outputFloors[v.Provider]
}

func openAIHostOf(rt routes.Route) openaihosts.Host {
	var p routes.Provider
	if v, vendor := rt.Upstream.(routes.Vendor); vendor {
		p = v.Provider
	}
	return openAIHosts[p]
}

func Build(rt routes.Route, key string, d Deps) (worker.Serving, error) {
	if up, attested := rt.Upstream.(routes.Attested); attested && rt.Serves.Kind() == catalog.KindTranscription {
		return attestedTranscription(rt, up, key, d)
	}
	if up, attested := rt.Upstream.(routes.Attested); attested {
		return attestedChat(rt, up, key, d)
	}
	return builders[rt.Upstream.(routes.Vendor).Provider][rt.Serves.Kind()](rt, key, d)
}

func ImageSpec(rt routes.Route) (media.ImageSpec, error) {
	serving, err := Build(rt, "", Deps{})
	if err != nil {
		return media.ImageSpec{}, err
	}
	images, ok := serving.(worker.Images)
	if !ok {
		return media.ImageSpec{}, fmt.Errorf("route %q serves %T, not images", rt.Model, serving)
	}
	return images.Spec(), nil
}

func VideoSpec(rt routes.Route) (media.VideoSpec, error) {
	serving, err := Build(rt, "", Deps{})
	if err != nil {
		return media.VideoSpec{}, err
	}
	videos, ok := serving.(worker.Videos)
	if !ok {
		return media.VideoSpec{}, fmt.Errorf("route %q serves %T, not videos", rt.Model, serving)
	}
	specced, ok := videos.VideoGenerator.(interface{ Spec() media.VideoSpec })
	if !ok {
		return media.VideoSpec{}, fmt.Errorf("route %q makes videos on %T, which names no spec", rt.Model, videos.VideoGenerator)
	}
	return specced.Spec(), nil
}

func Attester(rt routes.Route) string {
	if up, attested := rt.Upstream.(routes.Attested); attested {
		return up.Attester.Name
	}
	return ""
}

type Keys map[string]string

func ReadKeys(rts []routes.Route, getenv func(string) string) (Keys, error) {
	keys := Keys{}
	optional := routes.SlotKeyEnvs(rts)
	for _, name := range routes.KeyEnvs(rts) {
		key := getenv(name)
		if key == "" && slices.Contains(optional, name) {
			continue
		}
		if key == "" {
			return nil, fmt.Errorf("routes.json names api_key_env %s, which is unset", name)
		}
		if _, err := keypool.Load(getenv, name); err != nil {
			return nil, fmt.Errorf("routes.json api_key_env %s: %w", name, err)
		}
		keys[name] = key
	}
	return keys, nil
}

func ReadPools(rts []routes.Route, getenv func(string) string, opts ...keypool.Option) (map[string]*keypool.Pool, error) {
	pools := map[string]*keypool.Pool{}
	optional := routes.SlotKeyEnvs(rts)
	for _, name := range routes.KeyEnvs(rts) {
		if getenv(name) == "" && slices.Contains(optional, name) {
			continue
		}
		if getenv(name) == "" {
			return nil, fmt.Errorf("routes.json names api_key_env %s, which is unset", name)
		}
		slots, err := keypool.Load(getenv, name)
		if err != nil {
			return nil, fmt.Errorf("routes.json api_key_env %s: %w", name, err)
		}
		pools[name] = keypool.New(name, slots, opts...)
	}
	return pools, nil
}

func ReadPoolsEnviron(rts []routes.Route, environ []string, opts ...keypool.Option) (map[string]*keypool.Pool, error) {
	pools := map[string]*keypool.Pool{}
	optional := routes.SlotKeyEnvs(rts)
	for _, name := range routes.KeyEnvs(rts) {
		slots, err := keypool.LoadEnviron(environ, name)
		if errors.Is(err, keypool.ErrUnset) && slices.Contains(optional, name) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("routes.json api_key_env %s: %w", name, err)
		}
		pools[name] = keypool.New(name, slots, opts...)
	}
	return pools, nil
}

func Models(rts []routes.Route, keys Keys, d Deps) (map[string]worker.Model, error) {
	models := make(map[string]worker.Model, len(rts))
	for _, rt := range rts {
		m, err := model(rt, keys, d)
		if err != nil {
			return nil, err
		}
		models[rt.Model] = m
	}
	return models, nil
}

func model(rt routes.Route, keys Keys, d Deps) (worker.Model, error) {
	serves, err := Build(rt, keys[rt.APIKeyEnv], d)
	if err != nil {
		return worker.Model{}, err
	}
	m := worker.Model{ID: rt.ID, Endpoint: rt.Endpoint, Host: rt.Host, Tier: rt.Tier, Retention: rt.Retention, Attester: Attester(rt), Order: rt.Order, Place: rt.Place, Serves: serves}
	for _, b := range rt.Beside {
		beside, err := model(b, keys, d)
		if err != nil {
			return worker.Model{}, err
		}
		m.Beside = append(m.Beside, beside)
	}
	return m, nil
}

var limitFields = map[catalog.Tier]openaicompat.LimitField{catalog.Anon: openaicompat.MaxCompletionTokens, catalog.Private: openaicompat.MaxTokens}

func chatServed(rt routes.Route, c routes.Chat) (worker.Chat, error) {
	served := worker.Chat{ChatTerms: c.ChatTerms}
	if c.Tokenizer == "" {
		served.Tokens = worker.EstimatingTokenizer{TokenCounter: tokenizer.Any{}}
		return served, nil
	}
	counter, err := tokenizer.Load(c.Tokenizer)
	if err != nil {
		return worker.Chat{}, fmt.Errorf("route %q names %w", rt.Model, err)
	}
	served.Tokens = worker.ModelTokenizer{TokenCounter: counter}
	return served, nil
}

type newChatProvider func(rt routes.Route, c routes.Chat, key string, d Deps) chat.Provider

func chatBy(newProvider newChatProvider) builder[routes.Chat] {
	return func(rt routes.Route, c routes.Chat, key string, d Deps) (worker.Serving, error) {
		served, err := chatServed(rt, c)
		if err != nil {
			return nil, err
		}
		pool, slotKeys := d.keysFor(rt, key)
		var provider chat.Provider
		if pool != nil {
			providers := make([]chat.Provider, len(slotKeys))
			for i, k := range slotKeys {
				providers[i] = newProvider(rt, c, k, d)
			}
			provider = keypool.WrapChat(pool, providers)
		} else {
			provider = newProvider(rt, c, key, d)
		}
		served.Upstream = worker.Plain{Provider: provider, BusyWaits: chat.BusyWaits, Hedge: hedgeFor(rt, c)}
		served.Reasoning, served.ReasoningUncapped = rt.Upstream.(routes.Vendor).Provider.Reasoning(c.ReasoningEfforts), rt.ReasoningUncapped()
		served.SilentWhileReasoning, served.OutputLimit = rt.SilentWhileReasoning() && !c.ReasoningView.Summarizes(), rt.OutputLimit()
		// why: relay.json, which the worker never reads, gives role ultra to the unnamed morse-hosted endpoints alone.
		served.UltraPod = rt.Upstream == routes.Vendor{Provider: routes.ProviderMorseHosted} && rt.Place == catalog.PlaceUnnamed
		return served, nil
	}
}

func hedgeFor(rt routes.Route, c routes.Chat) chat.Hedge {
	if rt.Hedgeable() {
		return chat.DefaultHedge
	}
	if _, vendor := rt.Upstream.(routes.Vendor); !vendor {
		return chat.Hedge{}
	}
	h := chat.DefaultHedge
	h.NoRace = true
	if c.PrefillTPS > 0 {
		h.StallCeiling = chat.HostedStall(c.PrefillTPS)
	}
	if rt.SilentWhileReasoning() && !c.ReasoningView.Summarizes() {
		if h.StallFloor = rt.AnswerWait(); h.StallFloor == 0 {
			return chat.Hedge{}
		}
	}
	return h
}

func openAIProvider(rt routes.Route, _ routes.Chat, key string, d Deps) chat.Provider {
	sender := openaicompat.HTTPSender{Endpoint: upstream.Endpoint{BaseURL: rt.BaseURL, Auth: upstream.Bearer(key), HTTP: d.Client}}
	return &openaicompat.Provider{Sender: sender, Model: rt.UpstreamModel, LimitField: limitFields[rt.Tier]}
}

func translating(newProvider func(baseURL, key, model string, client *http.Client) *completions.Provider) newChatProvider {
	return func(rt routes.Route, c routes.Chat, key string, d Deps) chat.Provider {
		p := newProvider(rt.BaseURL, key, rt.UpstreamModel, d.Client)
		p.ReasoningView, p.AnswerWait = c.ReasoningView, rt.AnswerWait()
		return p
	}
}

func xaiProvider(rt routes.Route, _ routes.Chat, key string, d Deps) chat.Provider {
	return xai.NewChat(rt.BaseURL, key, rt.UpstreamModel, rt.Retention, d.Client)
}

func openAIHostProvider(rt routes.Route, c routes.Chat, key string, d Deps) chat.Provider {
	host := openAIHosts[rt.Upstream.(routes.Vendor).Provider]
	if rt.PodSlot && key == "" {
		return podpins.UnkeyedSlot{Endpoint: rt.Endpoint, KeyEnv: rt.APIKeyEnv}
	}
	if rt.PodSlot {
		return podpins.NewSlotChat(rt.Endpoint, d.Pods, func(base string, to []byte) chat.Provider {
			return host.NewEHBPChat(base, key, rt.UpstreamModel, to, c.Fixes, d.Client)
		})
	}
	if rt.EHBPKey != nil {
		return host.NewEHBPChat(rt.BaseURL, key, rt.UpstreamModel, rt.EHBPKey, c.Fixes, d.Client)
	}
	return host.NewChat(rt.BaseURL, key, rt.UpstreamModel, c.Fixes, d.Client)
}

func attestedChat(rt routes.Route, attested routes.Attested, key string, d Deps) (worker.Serving, error) {
	pool, slotKeys := d.keysFor(rt, key)
	primaryKey := slotKeys[0]
	up := attester.Upstream{BaseURL: rt.BaseURL, Host: rt.Host, Model: rt.UpstreamModel, APIKey: primaryKey}
	gate, err := d.Gates.gate(rt.Model, attested.Attester, up)
	if err != nil {
		return nil, err
	}
	served, err := chatServed(rt, rt.Serves.(routes.Chat))
	if err != nil {
		return nil, err
	}
	if !rt.Tier.Sealed() {
		plain := gate.Plain(up)
		var provider chat.Provider = plain
		if pool != nil {
			providers := make([]chat.Provider, len(slotKeys))
			providers[0] = plain
			for i := 1; i < len(slotKeys); i++ {
				slotUp := up
				slotUp.APIKey = slotKeys[i]
				providers[i] = gate.Plain(slotUp)
			}
			provider = keypool.WrapChat(pool, providers)
		}
		served.OutputLimit = rt.OutputLimit()
		upstream := worker.Plain{Provider: provider, Attester: plain, Hedge: hedgeFor(rt, rt.Serves.(routes.Chat))}
		if attested.Attester.RetriesBusy() {
			upstream.BusyWaits = chat.BusyWaits
		}
		served.Upstream = upstream
		return served, nil
	}
	route := gate.Route(up)
	if pool != nil {
		rts := make([]chat.VerbatimRoute, len(slotKeys))
		rts[0] = route
		for i := 1; i < len(slotKeys); i++ {
			slotUp := up
			slotUp.APIKey = slotKeys[i]
			rts[i] = gate.Route(slotUp)
		}
		route = keypool.WrapVerbatim(pool, rts)
	}
	served.Upstream = worker.Verbatim{Route: route}
	return served, nil
}

func attestedTranscription(rt routes.Route, attested routes.Attested, key string, d Deps) (worker.Serving, error) {
	serves := attested.Attester.Transcribes
	if rt.Tier.Sealed() {
		serves = attested.Attester.SealsAudio
	}
	if !serves() {
		return nil, fmt.Errorf("route %q is of kind %s, and %s serves no transcription", rt.Model, rt.Serves.Kind(), attested.Attester.Name)
	}
	pool, slotKeys := d.keysFor(rt, key)
	primaryKey := slotKeys[0]
	up := attester.Upstream{BaseURL: rt.BaseURL, Host: rt.Host, Model: rt.UpstreamModel, APIKey: primaryKey}
	gate, err := d.Gates.gate(rt.Model, attested.Attester, up)
	if err != nil {
		return nil, err
	}
	if rt.Tier.Sealed() {
		relay, ok := gate.Route(up).(chat.SealedTranscriber)
		if !ok {
			return nil, fmt.Errorf("route %q: %s relays no sealed recording", rt.Model, attested.Attester.Name)
		}
		sealed := relay
		if pool != nil {
			relays := make([]chat.SealedTranscriber, len(slotKeys))
			relays[0] = relay
			for i := 1; i < len(slotKeys); i++ {
				slotUp := up
				slotUp.APIKey = slotKeys[i]
				relays[i] = gate.Route(slotUp).(chat.SealedTranscriber)
			}
			sealed = keypool.WrapSealedTranscriber(pool, relays)
		}
		return worker.Transcription{Sealed: sealed, Attester: relay}, nil
	}
	transcriber := gate.(tee.Transcribing).Transcriber(up)
	var wrapped audio.Transcriber = transcriber
	if pool != nil {
		transcribers := make([]audio.Transcriber, len(slotKeys))
		transcribers[0] = transcriber
		for i := 1; i < len(slotKeys); i++ {
			slotUp := up
			slotUp.APIKey = slotKeys[i]
			transcribers[i] = gate.(tee.Transcribing).Transcriber(slotUp)
		}
		wrapped = keypool.WrapTranscriber(pool, transcribers)
	}
	return worker.Transcription{Transcriber: wrapped, Attester: transcriber}, nil
}

func openAITranscription(rt routes.Route, _ routes.PerCall, key string, d Deps) (worker.Serving, error) {
	pool, slotKeys := d.keysFor(rt, key)
	if pool == nil {
		return worker.Transcription{Transcriber: audio.NewOpenAI(rt.BaseURL, key, rt.UpstreamModel, d.Client)}, nil
	}
	transcribers := make([]audio.Transcriber, len(slotKeys))
	for i, k := range slotKeys {
		transcribers[i] = audio.NewOpenAI(rt.BaseURL, k, rt.UpstreamModel, d.Client)
	}
	return worker.Transcription{Transcriber: keypool.WrapTranscriber(pool, transcribers)}, nil
}

func openAISpeech(rt routes.Route, _ routes.PerCall, key string, d Deps) (worker.Serving, error) {
	pool, slotKeys := d.keysFor(rt, key)
	if pool == nil {
		return worker.Speech{Speaker: speech.NewOpenAI(rt.BaseURL, key, rt.UpstreamModel, d.Client)}, nil
	}
	speakers := make([]speech.Speaker, len(slotKeys))
	for i, k := range slotKeys {
		speakers[i] = speech.NewOpenAI(rt.BaseURL, k, rt.UpstreamModel, d.Client)
	}
	return worker.Speech{Speaker: keypool.WrapSpeaker(pool, speakers)}, nil
}

type newGenerator[G any] func(baseURL, apiKey, model string, client *http.Client) (G, error)

func TinfoilKey(rts []routes.Route, keys Keys) string {
	for _, rt := range rts {
		for _, up := range append([]routes.Route{rt}, rt.Beside...) {
			if served, attested := up.Upstream.(routes.Attested); attested && served.Attester == attester.Tinfoil && keys[up.APIKeyEnv] != "" {
				return keys[up.APIKeyEnv]
			}
		}
	}
	return ""
}

func screened(rt routes.Route) worker.Screened {
	return worker.Screened{Uncensored: rt.Uncensored, Adult: rt.Adult}
}

func imagesBy[G media.ImageGenerator](newGen newGenerator[G]) builder[routes.Image] {
	return func(rt routes.Route, _ routes.Image, key string, d Deps) (worker.Serving, error) {
		pool, slotKeys := d.keysFor(rt, key)
		if pool == nil {
			gen, err := newGen(rt.BaseURL, key, rt.UpstreamModel, d.Client)
			if err != nil {
				return nil, upstreamModelError(rt, err)
			}
			return worker.Images{ImageGenerator: gen, Screened: screened(rt)}, nil
		}
		gens := make([]media.ImageGenerator, len(slotKeys))
		for i, k := range slotKeys {
			gen, err := newGen(rt.BaseURL, k, rt.UpstreamModel, d.Client)
			if err != nil {
				return nil, upstreamModelError(rt, err)
			}
			gens[i] = gen
		}
		return worker.Images{ImageGenerator: keypool.WrapImages(pool, gens), Screened: screened(rt)}, nil
	}
}

func videosBy[G media.VideoGenerator](newGen newGenerator[G]) builder[routes.Video] {
	return func(rt routes.Route, _ routes.Video, key string, d Deps) (worker.Serving, error) {
		gen, err := newGen(rt.BaseURL, key, rt.UpstreamModel, d.Client)
		if err != nil {
			return nil, upstreamModelError(rt, err)
		}
		sealing := worker.ClipUnsealed
		switch {
		case rt.UploadsVideo():
			sealing = worker.ClipVendorUpload
		case rt.SealsVideo():
			sealing = worker.ClipEnclavePull
		}
		return worker.Videos{VideoGenerator: gen, Sealing: sealing, Screened: screened(rt)}, nil
	}
}

func parallelSearch(rt routes.Route, _ routes.PerCall, key string, d Deps) (worker.Serving, error) {
	if rt.UpstreamModel == parallel.ShoppingModel {
		return worker.Search{Searcher: parallel.NewShopping(rt.BaseURL, key, d.Client, productimage.New()), SealedOnly: true}, nil
	}
	pool, slotKeys := d.keysFor(rt, key)
	if pool == nil {
		searcher, err := parallel.NewSearch(rt.BaseURL, key, rt.UpstreamModel, d.Client)
		if err != nil {
			return nil, upstreamModelError(rt, err)
		}
		return worker.Search{Searcher: searcher}, nil
	}
	searchers := make([]web.Searcher, len(slotKeys))
	for i, k := range slotKeys {
		searcher, err := parallel.NewSearch(rt.BaseURL, k, rt.UpstreamModel, d.Client)
		if err != nil {
			return nil, upstreamModelError(rt, err)
		}
		searchers[i] = searcher
	}
	return worker.Search{Searcher: keypool.WrapSearch(pool, searchers)}, nil
}

func parallelFetch(rt routes.Route, _ routes.PerCall, key string, d Deps) (worker.Serving, error) {
	pool, slotKeys := d.keysFor(rt, key)
	if pool == nil {
		fetcher, err := parallel.NewExtract(rt.BaseURL, key, rt.UpstreamModel, d.Client)
		if err != nil {
			return nil, upstreamModelError(rt, err)
		}
		return worker.Fetch{Fetcher: fetcher}, nil
	}
	fetchers := make([]web.Fetcher, len(slotKeys))
	for i, k := range slotKeys {
		fetcher, err := parallel.NewExtract(rt.BaseURL, k, rt.UpstreamModel, d.Client)
		if err != nil {
			return nil, upstreamModelError(rt, err)
		}
		fetchers[i] = fetcher
	}
	return worker.Fetch{Fetcher: keypool.WrapFetch(pool, fetchers)}, nil
}

func parallelResearch(rt routes.Route, _ routes.PerCall, key string, d Deps) (worker.Serving, error) {
	unwrapped := d.OnResearchUnwrapped
	if unwrapped == nil {
		unwrapped = func() {}
	}
	researcher, err := parallel.NewResearch(rt.BaseURL, key, rt.UpstreamModel, d.Client, unwrapped)
	if err != nil {
		return nil, upstreamModelError(rt, err)
	}
	return worker.Research{Researcher: researcher}, nil
}

func upstreamModelError(rt routes.Route, err error) error {
	return fmt.Errorf("route %q upstream_model %w", rt.Model, err)
}
