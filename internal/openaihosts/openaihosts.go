package openaihosts

import (
	"encoding/json"
	"maps"
	"net/http"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
	"morse/backend/internal/openaicompat"
	"morse/backend/internal/phala"
	"morse/backend/internal/podstate"
	"morse/backend/internal/upstream"
)

const ZDRValue = "required"

type Host struct {
	answerWait     time.Duration
	Name           string
	ZDRHeader      string
	admit          func(chat.Call) error
	refuse         func(upstream.Reply) error
	limitField     openaicompat.LimitField
	thinkingField  string
	sendsCacheKey  bool
	cacheKeyHeader string
	sendsCacheSalt bool
	force          map[string]json.RawMessage
	usageEachChunk bool
	reasoningKeys  []string
	streamsOnly    bool
	pinsPhala      bool
	noSeed         bool
	noParallel     bool
	respellsTools  bool
}

// why: each host's chat template reads an assistant message's earlier reasoning from reasoning_content, and Wafer's
// Kimi K3 only from reasoning (replay probes of 2026-11-24, 29 host and model pairs, no host refused either key).
var (
	replaysReasoningContent = []string{"reasoning_content"}
	replaysBothKeys         = []string{"reasoning_content", "reasoning"}
)

var (
	// why: asked for usage on every chunk, Wafer, Isoquant and Morph give the cached share from the first count on (live
	// on 2026-12-25). Never ask a host that holds it back to its last chunk, as Relace and OpenUncensored do: that count
	// takes the place of the credit worker.cachedByEarlierCall gives. Lyber answers the ask with 400, Heabsy ignores it.
	Wafer    = Host{Name: "wafer", ZDRHeader: "Wafer-ZDR", limitField: openaicompat.MaxTokens, usageEachChunk: true, reasoningKeys: replaysBothKeys}
	Isoquant = Host{Name: "isoquant", ZDRHeader: "Isoquant-ZDR", admit: openaicompat.FunctionToolsTextAndImages, limitField: openaicompat.MaxTokens, usageEachChunk: true, reasoningKeys: replaysReasoningContent}
	// why: on Novita, Ling 3 and GLM 4.5 Air to 5.1 stop only at max_tokens, and Qwen3.5 and Qwen3.8 27B only at
	// max_completion_tokens. A whole Ling 3.0 or MiMo V2.6 Pro reply cut there can count its reasoning twice in
	// completion_tokens, and a stream's usage does not (live requests of 2026-12-03).
	Novita = Host{Name: "novita", limitField: openaicompat.BothLimitFields, thinkingField: "enable_thinking", reasoningKeys: replaysReasoningContent, streamsOnly: true}
	// why: Morph's x-session-id reaches region and worker placement (docs.morphllm.com/sdk/components/caching.md);
	// dynamo-global also answers uncompilable tool or json_schema requests with 429 service_overloaded (live probes,
	// 2026-12-26), which morphRefusal marks so openaicompat flags schema-carrying calls.
	Morph = Host{Name: "morph", limitField: openaicompat.MaxTokens, usageEachChunk: true, cacheKeyHeader: "X-Session-Id", reasoningKeys: replaysReasoningContent, refuse: morphRefusal}
	// why: DeepInfra documents that requests with the same prompt_cache_key and model share a KV cache
	// (https://docs.deepinfra.com/chat/prompt-caching.md). Wafer, Isoquant and Novita document no cache key.
	DeepInfra = Host{Name: "deepinfra", limitField: openaicompat.MaxTokens, sendsCacheKey: true, reasoningKeys: replaysReasoningContent}
	// why: Phala's zero data retention is a field of the request body, so it is forced on every request as the
	// attested Phala route forces it (internal/phala), with the usage on each chunk that route asks for.
	PhalaZDR = Host{Name: "phala-zdr", limitField: openaicompat.MaxTokens, force: map[string]json.RawMessage{"provider": json.RawMessage(phala.Constraint)}, usageEachChunk: true, reasoningKeys: replaysReasoningContent, pinsPhala: true}
	// why: RunPod's proxy answers 524 when the pod sends no byte for about two minutes, so the pod is always sent a
	// stream; a whole reply is joined here (server/sim/hosted_long_whole_test.go).
	MorseHosted = Host{Name: "morse-hosted", answerWait: 20 * time.Minute, admit: openaicompat.SchemasWithinCaps, limitField: openaicompat.MaxTokens, reasoningKeys: replaysReasoningContent, refuse: hostedRefusal, sendsCacheSalt: true, streamsOnly: true}
	Heabsy      = Host{Name: "heabsy", limitField: openaicompat.MaxTokens, reasoningKeys: replaysReasoningContent}
	// why: Lyber is always sent a stream, and a whole reply is joined from it. It answers seed (Nov 29, 2026) and
	// parallel_tool_calls, true or false (Dec 4, 2026), with 400 unsupported_parameter, so both are left out, not
	// refused: a reply without them still answers, and the reply to a false is still cut to one call here.
	Lyber = Host{Name: "lyber", limitField: openaicompat.MaxTokens, reasoningKeys: replaysReasoningContent, streamsOnly: true, noSeed: true, noParallel: true}
	// why: Bedrock's Chat Completions takes the output limit as max_completion_tokens, the OpenAI field.
	Bedrock = Host{Name: "bedrock", limitField: openaicompat.MaxCompletionTokens, reasoningKeys: replaysReasoningContent}
	// why: Abliteration documents prompt_cache_key as the routing hint that keeps a conversation's requests on a warm
	// cache (https://docs.abliteration.ai/capabilities/prompt-caching.md).
	Abliteration = Host{Name: "abliteration", limitField: openaicompat.MaxTokens, sendsCacheKey: true, reasoningKeys: replaysReasoningContent}
	// why: by default OpenUncensored may pass a request to a partner's build at the partner's price, or answer with
	// another model (https://openuncensored.com/docs, Routing), so every body keeps it to its own GPUs, this model and
	// zero retention (https://openuncensored.com/privacy), as PhalaZDR's does.
	OpenUncensored = Host{Name: "openuncensored", limitField: openaicompat.MaxTokens, force: map[string]json.RawMessage{"routing": json.RawMessage(openUncensoredOwnGPUs)}, reasoningKeys: replaysReasoningContent}
	// why: Relace documents prompt_cache_key for session affinity (https://docs.relace.ai/docs/open-models/quickstart), omits
	// seed from supported_parameters in GET https://models.relace.ai/v1/models (checked 2026-12-14), and refuses the tool
	// schema spellings internal/toolschema rewrites.
	Relace = Host{Name: "relace", limitField: openaicompat.MaxTokens, sendsCacheKey: true, reasoningKeys: replaysReasoningContent, noSeed: true, respellsTools: true}
)

const openUncensoredOwnGPUs = `{"only":["openuncensored"],"allow_fallbacks":false,"compliance":["zdr"]}`

func morphRefusal(r upstream.Reply) error {
	if r.Status == http.StatusTooManyRequests && apierr.VendorCodeOf(r.Body) == "service_overloaded" {
		return openaicompat.ServiceOverloaded{Err: apierr.ErrUpstreamBusy}
	}
	return apierr.SanitizedUpstreamError(r.Status, r.Body)
}

func Hosts() []Host {
	return []Host{Wafer, Isoquant, Novita, Morph, DeepInfra, PhalaZDR, Heabsy, Lyber, Abliteration, OpenUncensored, Relace, Bedrock, MorseHosted}
}

func (h Host) Endpoint(baseURL, key string, client *http.Client) upstream.Endpoint {
	auth := upstream.Bearer(key)
	if h.ZDRHeader != "" {
		if auth == nil {
			auth = http.Header{}
		}
		auth.Set(h.ZDRHeader, ZDRValue)
	}
	e := upstream.Endpoint{BaseURL: baseURL, Auth: auth, HTTP: client, AnswerWait: h.answerWait, Refuse: h.refuse}
	if h.Name == MorseHosted.Name {
		e.ObserveReply = podstate.SeeHeaders
	}
	return e
}

func (h Host) SwitchesThinking() bool { return h.thinkingField != "" }

func (h Host) TakesSeed() bool { return !h.noSeed }

func (h Host) NewEHBPChat(baseURL, key, model string, to []byte, fixes catalog.Fixes, client *http.Client) *openaicompat.Provider {
	p := h.NewChat(baseURL, key, model, fixes, client)
	p.Sender = openaicompat.EHBPSender{Endpoint: h.Endpoint(baseURL, key, client), To: to}
	p.SendsPodOnly = h.Name == MorseHosted.Name
	p.SendsLane = h.Name == MorseHosted.Name
	p.SendsYields = h.Name == MorseHosted.Name
	p.SendsValueHandBack = h.Name == MorseHosted.Name
	return p
}

func (h Host) NewChat(baseURL, key, model string, fixes catalog.Fixes, client *http.Client) *openaicompat.Provider {
	var sender openaicompat.Sender = openaicompat.HTTPSender{Endpoint: h.Endpoint(baseURL, key, client)}
	if h.pinsPhala {
		sender = phala.PinSessions(h.Endpoint(baseURL, key, client), model, client)
	}
	return &openaicompat.Provider{
		Sender:          sender,
		Model:           model,
		Force:           maps.Clone(h.force),
		ContinuousUsage: h.usageEachChunk,
		LimitField:      h.limitField,
		Admit:           h.admit,
		Fixes:           fixes,
		ThinkingField:   h.thinkingField,
		ReasoningKeys:   h.reasoningKeys,
		SendsCacheKey:   h.sendsCacheKey,
		CacheKeyHeader:  h.cacheKeyHeader,
		SendsCacheSalt:  h.sendsCacheSalt,
		StreamsOnly:     h.streamsOnly,
		NoSeed:          h.noSeed,
		NoParallel:      h.noParallel,
		RespellsTools:   h.respellsTools,
	}
}
