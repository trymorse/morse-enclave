package worker

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync/atomic"
	"time"

	"morse/backend/internal/affinity"
	"morse/backend/internal/apierr"
	"morse/backend/internal/billing/measure"
	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
	"morse/backend/internal/compaction"
	"morse/backend/internal/dialect"
	"morse/backend/internal/e2ee"
	"morse/backend/internal/e2ee/ehbp"
	"morse/backend/internal/health"
	"morse/backend/internal/keypool"
	"morse/backend/internal/morsereceipt"
	"morse/backend/internal/openaicompat"
	"morse/backend/internal/phala"
	"morse/backend/internal/plans/limits"
	"morse/backend/internal/podstate"
	"morse/backend/internal/upstream"
)

// HeaderTier names the tier of the endpoint that serves a chat reply. Failover moves a request only before its first
// byte, so the tier of the attempt that begins the reply is final.
const HeaderTier = "X-Tier"

// why: the captain chose to keep serving a retired id and name its successor on the reply, so a caller is never
// switched to another model without a word.
const HeaderModelSuccessor = "X-Model-Successor"

type chatRoute struct {
	catalog.ChatTerms
	Upstream             ChatUpstream
	Reasoning            chat.Reasoning
	ReasoningUncapped    bool
	SilentWhileReasoning bool
	OutputLimit          chat.LimitKeeping
	UltraPod             bool
	Tokens               TokenSource
	model                catalog.ModelID
	endpoint             catalog.EndpointID
	attester             string
	speaks               *chat.Scheme
	tier                 catalog.Tier
	retention            catalog.Retention
	order                int
	aliased              bool
	smallerHost          bool
	// onBehalf marks a route derived from a sealed one for a key's plaintext chat, which the relay re-derives.
	onBehalf    bool
	sentWithout []string
}

func (c Chat) route(model catalog.ModelID, vendor Model) chatRoute {
	return chatRoute{ChatTerms: c.ChatTerms, Upstream: c.Upstream, Reasoning: c.Reasoning, ReasoningUncapped: c.ReasoningUncapped, SilentWhileReasoning: c.SilentWhileReasoning, OutputLimit: c.OutputLimit, UltraPod: c.UltraPod, Tokens: c.Tokens, model: model, endpoint: vendor.Endpoint, attester: vendor.Attester, speaks: c.Upstream.Speaks(), tier: vendor.Tier, retention: vendor.Retention, order: vendor.Order}
}

func vendorFor(vendors []chatRoute, p protocol) chatRoute {
	for _, v := range vendors[1:] {
		if v.speaks == p.scheme {
			return v
		}
	}
	return vendors[0]
}

func (r chatRoute) misserved(p protocol, compaction bool) error {
	if compaction && r.tier.Sealed() {
		return errCompactionSealed
	}
	return refuseProtocol(r.speaks, p)
}

func (r chatRoute) clamp(granted, asked int) int {
	limit := min(granted, r.MaxOutputTokens)
	if asked > 0 {
		limit = min(limit, asked)
	}
	return max(limit, 0)
}

func askedOutput(req *chat.Request) int {
	if asked := req.OutputLimits(); len(asked) > 0 {
		return asked[0]
	}
	return 0
}

type openedChat struct {
	cuts
	routes            []chatRoute
	first             chatRoute
	slotBackups       []chatRoute
	candidates        []openedCandidate
	primaryModel      catalog.ModelID
	fallbackFrom      string
	activeRequested   string
	activeRetiredJSON bool
	protocol          protocol
	call              chat.Call
	asked             int
	launch            *chat.Launch
	own               *chat.OwnFrame
	writing           *chat.Writing
	promptComment     []byte
	character         chat.Character
	promptBytes       int
	// afterCut is set while a reply sealed whole runs (see outlivesCut).
	afterCut *afterCut
	record   *cutRecord
	// veil is set on a chat that asked for the Privacy Veil, from /open until its run ends, and veilMeasure once it ran.
	veil               *openedVeil
	veilMeasure        *VeilMeasure
	veilEntities       int
	runStart           time.Time
	veilTook           time.Duration
	dialect            dialect.Dialect
	reply              func() dialect.Encoder
	relayNamed         bool
	ownCacheKey        func(catalog.EndpointID) string
	keySeed            [32]byte
	hasKeySeed         bool
	successor          string
	droppedParameters  []string
	setsSettings       bool
	podSamplingDiffers bool
	ultra1214Differs   bool
	reqMethod          string
	reqPath            string
	// why: hashed only when a receipt is signed, so the open never waits on it. The door's fallback seals these bytes
	// in place after the open, but only once it has cut this chat, which then signs no receipt.
	reqBody      []byte
	reqNonce     string
	reqTransport string
	// why: a run that ends on its pod's hand-back leaves its one-attempt flag here for the run that continues it on this
	// handle, so the pod's call and the vendors' together stay one attempt.
	handedOn *atomic.Bool
}

func (o *openedChat) attempts(cg ChatGrant) *atomic.Bool {
	spent := cmp.Or(o.handedOn, new(atomic.Bool))
	o.handedOn = nil
	if cg.PodScheduling.EndsOnHandBack {
		o.handedOn = spent
	}
	return spent
}

func (o *openedChat) reqBodySHA256() string {
	if o.reqBody == nil {
		return ""
	}
	sum := sha256.Sum256(o.reqBody)
	return hex.EncodeToString(sum[:])
}

// played is the character the chat plays: the launch the proxy checked, the user's own character whose rules it
// checked, or the one whose prompt opens the client's system message.
func (o *openedChat) played(cast chat.Cast) chat.Character {
	if o.launch != nil {
		return o.launch.Character()
	}
	if o.own != nil {
		return o.own.Character()
	}
	text, _ := o.call.SystemText()
	return cast.Plays(text)
}

func (w *InProcess) openChat(o Opening, d dialect.Dialect, compaction bool) (Admission, error) {
	tag := o.Path == tagPath
	p := protocolOf(o.Header.Get)
	if o.KeyCaller && p.scheme != nil {
		return nil, catalog.ErrKeyE2EE
	}
	if tag && p.scheme == nil {
		return nil, errTagRouteNotAllowed
	}
	if err := refuseV21(o); err != nil {
		return nil, err
	}
	cached, sent, err := w.decodeChat(o, p, d)
	if err != nil {
		return nil, err
	}
	req, reply := cached.req, cached.reply
	modelIDs, err := resolveChatModels(req, p, o, compaction)
	if err != nil {
		return nil, err
	}
	multiModel := len(modelIDs) > 1
	primaryModel := modelIDs[0]
	if p.scheme == nil {
		req = req.Without("models").WithModel(primaryModel)
	}
	veilAsk, err := w.veilAsk(o, p, req)
	if err != nil {
		return nil, err
	}
	var want providerAsk
	var wantErr error
	if p.scheme == nil {
		req = req.Without(privacyVeilField)
		want, wantErr = floorOf(req)
		if wantErr == nil && want.oneTier && len(modelIDs) > 1 {
			modelIDs = modelIDs[:1]
			multiModel = false
		}
	}
	ask := askOf(p, o.KeyCaller, req)
	var digest affinity.Digest
	var byOpening bool
	if o.inTheClear(ask) {
		digest, byOpening = cached.aff.digest, cached.aff.byOpening
	}
	surviving, primaryErr, err := w.narrowCandidates(modelIDs, candidateOpenCtx{req: req, p: p, ask: ask, want: want, wantErr: wantErr, o: o, compaction: compaction, aff: cached.aff})
	if err != nil {
		return nil, err
	}
	if o.Launch != nil && !o.Cast.Casts(*o.Launch) {
		return nil, errLaunchNotCast
	}
	if o.Own != nil && (o.Launch != nil || o.Own.Base != o.Cast.Rules()) {
		return nil, errOwnNotCast
	}
	if o.Writing != nil {
		for _, e := range o.Writing.Examples {
			if !o.Cast.Casts(e.Launch) {
				return nil, errLaunchNotCast
			}
		}
	}
	firstCand := surviving[0]
	routes := firstCand.routes
	route := routes[0]
	if tag && !isTagRoute(firstCand.model, route.endpoint, route.tier) {
		return nil, errTagRouteNotAllowed
	}
	if tag && (o.Launch != nil || o.Own != nil || o.Writing != nil) {
		return nil, errTagNotAllowed
	}
	reqTransport, reqNonce := receiptRequestMeta(o)
	oc := &openedChat{cuts: newCuts(), routes: routes, first: route, candidates: surviving, primaryModel: catalog.ModelID(primaryModel), activeRequested: firstCand.requested, activeRetiredJSON: firstCand.retiredJSONObject, protocol: p, call: chat.Call{Request: req, RouteEffort: route.DefaultReasoningEffort, Efforts: route.ReasoningEfforts, Settings: firstCand.settings, CarryReasoning: !o.KeyCaller && p.scheme == nil && req.CarriesReasoning(), AdmitsE2EEV21: o.PhalaE2EEV21}, launch: o.Launch, own: o.Own, writing: o.Writing, dialect: d, reply: reply,
		relayNamed: o.inTheClear(ask), ownCacheKey: firstCand.ownCacheKey, keySeed: firstCand.keySeed, hasKeySeed: firstCand.hasKeySeed, successor: firstCand.successor, droppedParameters: firstCand.droppedParameters,
		setsSettings:       o.KeyCaller && !compaction && p.scheme == nil && openaicompat.SetsSetting(req),
		podSamplingDiffers: slices.ContainsFunc(surviving, func(c openedCandidate) bool { return c.podSamplingDiffers }),
		ultra1214Differs:   slices.ContainsFunc(surviving, func(c openedCandidate) bool { return c.ultra1214Differs }),
		reqMethod:          cmp.Or(o.Method, http.MethodPost), reqPath: cmp.Or(o.Path, "/v1/chat/completions"), reqBody: sent, reqNonce: reqNonce, reqTransport: reqTransport}
	switch {
	case w.phalaPinsRequired && p.scheme == e2ee.Scheme && !phala.PinsSessions(req):
		err = phala.ErrSessionsRequired
	case compaction:
		err = oc.compact(o.Cast)
	default:
		err = route.Upstream.admit(oc, o.Cast)
	}
	if err == nil && tag {
		err = admitTag(oc)
	}
	if err == nil && w.phalaPinsRequired && p.scheme == e2ee.Scheme {
		err = w.pinsListed(o.context(), route, req)
	}
	if err == nil && route.onBehalf && oc.call.Request != req {
		err = unsealableRefusal(openaicompat.Unsealable(oc.call.Request, route.NativeTools), route.NativeTools)
	}
	if err == nil && veilAsk != nil {
		oc.veil, err = w.planVeil(o, *veilAsk, req)
	}
	if err != nil {
		return nil, err
	}
	oc.record = newCutRecord(w.cutRecord, string(firstCand.model), p)
	var sealedNonce string
	if params, ok := p.params.(e2ee.Params); ok {
		if err := w.nonces.admit(params, w.now()); err != nil {
			return nil, protocolRefusal(err)
		}
		sealedNonce = params.Nonce()
	}
	attachments, attachmentBytes, _ := oc.call.Attachments()
	videoClips, _, _ := oc.call.Videos()
	videoTokensPerClip := 0
	if videoClips > 0 {
		videoTokensPerClip = maxVideoTokensPerClip(routes)
	}
	promptSize := oc.call.Size()
	_, enveloped := p.params.(chat.Enveloped)
	admission := ChatAdmission{
		Model: firstCand.model, Candidates: endpointsOf(routes), LastResort: lastResorts(routes), PodExcludedBy: firstCand.podExcludedBy, Affinity: digest, ByOpening: byOpening, MaxPrice: want.maxPrice, OnBehalf: route.onBehalf,
		PromptSize: promptSize, PromptBytes: limits.KibibytesCovering(oc.promptBytes), TextMessages: textMessages(oc.call, fitsSmallerHost(surviving, promptSize)), PromptCounted: promptCounted(oc.call), OutputAsked: oc.asked,
		Stream: req.Stream, Compaction: compaction, Tag: tag, Character: oc.character, SealedNonce: sealedNonce, PinBytes: pinBytes(req), SealedHexBytes: route.sealedHexBytes(oc.call.Request), Enveloped: enveloped,
		Attachments: attachments, AttachmentBytes: attachmentBytes, VideoClips: videoClips, VideoTokensPerClip: videoTokensPerClip, CreditsOnly: o.creditsOnly, AppChat: appChat(o, surviving),
	}
	if !o.inEnclave() && p.scheme == nil {
		admission.SettingNames = slices.Concat(firstCand.settings, firstCand.droppedParameters)
	}
	if multiModel {
		attachFallbacks(&admission, surviving, primaryErr)
	}
	if oc.veil != nil {
		admission.PrivacyVeil = oc.veil.admission()
	}
	// why: keep hands oc to the expiry timer, whose forget drops its veil, so the admission reads oc before it.
	admission.admitted = admitted{w.keep(o, oc)}
	oc.record.kept(admission.Handle())
	return admission, nil
}

// keeping is the narrowing that, when it applies, keeps the routes keep admits and refuses with refuse(routes) when it
// keeps none.
func keeping(name string, applies bool, keep func(chatRoute) bool, refuse func([]chatRoute) error) narrowing {
	return strictNarrowing{name: name, keep: func(routes []chatRoute) ([]chatRoute, error) {
		if !applies {
			return routes, nil
		}
		kept := slices.DeleteFunc(slices.Clone(routes), func(r chatRoute) bool { return !keep(r) })
		if len(kept) == 0 {
			return nil, refuse(routes)
		}
		return kept, nil
	}}
}

func plaintextNarrowings(name chatName, c candidateOpenCtx, req *chat.Request, out *narrowedSettings) []narrowing {
	steps := []narrowing{
		strictNarrowing{name: "privacy floor", keep: func(routes []chatRoute) ([]chatRoute, error) {
			return name.atFloor(routes, c.want.floor, c.o.KeyCaller)
		}},
		withoutUnsealable(req),
	}
	steps = append(steps, c.want.narrowings(name, c.o.KeyFloor)...)
	steps = append(steps, admittingImages(req), readingVideo(name, req), admittingVideo(req))
	if c.o.KeyCaller && !c.compaction {
		steps = append(steps, settingsNarrowings(c, req, out)...)
		steps = append(steps, takingTools(req), takingAForcedTool(req), readingImages(req))
	}
	return steps
}

var anyJSONObject = json.RawMessage(`{"type":"json_schema","json_schema":{"name":"json_object","schema":{"type":"object"}}}`)

func asRetiredNameWasServed(name chatName, req *chat.Request) *chat.Request {
	if format, asked := openaicompat.ResponseFormatOf(req); !asked || format != catalog.ResponseFormatJSONObject {
		return req
	}
	honoured := func(f catalog.ResponseFormat) bool {
		return slices.ContainsFunc(slices.Concat(name.named, name.plaintext), func(r chatRoute) bool { return r.ResponseFormats.Honours(f) })
	}
	if honoured(catalog.ResponseFormatJSONObject) || !honoured(catalog.ResponseFormatJSONSchema) {
		return req
	}
	return req.With("response_format", anyJSONObject)
}

// takingTools keeps the routes that send a key's chat its tools when the chat lets the model call one, and refuses the
// chat when every route of its model is served without tools (tools false). Such a route drops a chat's tools, so the
// model would answer in prose a call it was asked to make, and an agent waiting on a tool call would never see one. A
// chat whose tool_choice is "none" lets the model call nothing, so its tools are dropped as before.
func takingTools(req *chat.Request) narrowing {
	return keeping("tools", callsTools(req), func(r chatRoute) bool { return !r.NoTools }, func([]chatRoute) error { return toolsRefusal(req.Model) })
}

// callsTools is whether a chat lets the model call a tool: it offers tools, or names a tool_choice that makes the model
// call one, and its tool_choice is not "none". A tools or tool_choice of the wrong shape counts, and is refused later.
func callsTools(req *chat.Request) bool {
	var tools []json.RawMessage
	var choice json.RawMessage
	toolsErr := req.Decode("tools", &tools)
	req.Decode("tool_choice", &choice)
	switch string(choice) {
	case `"none"`:
		return false
	case "", "null", `"auto"`:
		return toolsErr != nil || len(tools) > 0
	}
	return true
}

// why: Novita answers a tool_choice that forces a call with a 400 naming nothing, on Kimi K2.6 while it reasons and on
// Kimi K2.7 Code always (direct calls, 2026-11-24), so such a chat goes to the model's next host or is refused here.
func takingAForcedTool(req *chat.Request) narrowing {
	return keeping("forced tool", forcesATool(req), func(r chatRoute) bool { return !r.RefusesForcedTool }, func([]chatRoute) error {
		return apierr.Invalid(http.StatusBadRequest, "unsupported_parameter",
			"tool_choice is refused: the host that serves "+req.Model+" takes no tool_choice that makes the model call a tool. "+
				"Send tool_choice \"auto\" and ask for the call in the prompt, or send the request to a model that takes one.").Naming("tool_choice")
	})
}

func forcesATool(req *chat.Request) bool {
	var choice json.RawMessage
	req.Decode("tool_choice", &choice)
	choice = bytes.TrimSpace(choice)
	return string(choice) == `"required"` || bytes.HasPrefix(choice, []byte("{"))
}

func toolsRefusal(model string) error {
	return apierr.Invalid(http.StatusBadRequest, "unsupported_parameter",
		"tools is refused: "+model+" is served without tools (GET /v1/models lists it with tools false), so the model could call none of them. "+
			"Send the request without tools, with tool_choice \"none\", or to a model that takes tools.").Naming("tools")
}

// requestOf reads a request from its body, or, when its scheme seals the body whole, from its clear headers:
// the body is then ciphertext the worker relays unread.
func requestOf(raw []byte, p protocol) (*chat.Request, error) {
	if sealed, ok := p.params.(chat.Enveloped); ok {
		envelope, err := sealed.Envelope(raw)
		if err != nil {
			return nil, protocolRefusal(err)
		}
		return chat.EnvelopedRequest(raw, envelope, sealed.OutputLimit()), nil
	}
	if p.scheme == nil || !p.scheme.SealsBody {
		req, err := chat.ParseRequestBytes(raw)
		if err != nil {
			return nil, contentRefusal(err)
		}
		return req, nil
	}
	if p.err != nil {
		return nil, protocolRefusal(p.err)
	}
	if !ehbp.Framed(raw) {
		return nil, protocolRefusal(ehbp.ErrNotFramed)
	}
	sealed := p.params.(chat.BodySealed)
	return chat.SealedBodyRequest(raw, sealed.SealedModel(), sealed.OutputLimit()), nil
}

var vendorFaults = map[health.Outcome]bool{health.UpstreamBusy: true, health.UpstreamUnavailable: true, health.UpstreamQuota: true, health.UpstreamRefused: true, health.UpstreamError: true}

type attempt struct {
	route       chatRoute
	call        chat.Call
	waits       []time.Duration
	promptBound int
	// hedgeAfter is how long the call may stay silent before a second call to the same endpoint races it, and
	// stallAfter before it is given up as stalled. Zero is never.
	hedgeAfter, stallAfter time.Duration
	skipHandBack           bool
	endsOnHandBack         bool
	waitsPodOnly           bool
	// veil restores this call's reply. The attempt takes it when the walk starts the try, so a try that outlives the
	// run never reads the chat's veil after the run drops it.
	veil      *replyVeil
	usageCost *keyBill
}

func (o *openedChat) cacheKey(r chatRoute, g ChatGrant) string {
	switch {
	case o.relayNamed:
		return g.CacheKeys[r.endpoint]
	case o.ownCacheKey == nil:
		return ""
	}
	return o.ownCacheKey(r.endpoint)
}

// why: door API-key calls (askOnBehalf) enter through the enclave with a per-key veilPartition, so deriving their
// vendor cache keys here keeps all prompt-derived data inside the enclave while restoring vendor prompt caching.
func (w *InProcess) ownCacheKey(o Opening, ask chatAsk, model catalog.ModelID, aff chatAffinity) func(catalog.EndpointID) string {
	if !o.inEnclave() || !ask.takesOwnCacheKey() || !aff.byOpening {
		return nil
	}
	partition, err := base64.RawURLEncoding.DecodeString(o.veilPartition)
	if err != nil {
		return nil
	}
	return func(endpoint catalog.EndpointID) string {
		return w.sealing.cacheKey().CacheKey(w.now(), endpoint, model, partition, aff.digest)
	}
}

func keyAffinityOf(o Opening, model catalog.ModelID, aff chatAffinity) ([32]byte, bool) {
	if aff.optedOut {
		return [32]byte{}, false
	}
	if !aff.digest.IsZero() {
		return keypool.SeedFromDigest(string(model), aff.digest), true
	}
	if !o.KeyCaller && o.veilPartition != "" {
		return keypool.SeedFromPartition(string(model), o.veilPartition), true
	}
	return [32]byte{}, false
}

// hedge is the route's Hedge for c. Only a stream hedges.
func (r chatRoute) hedge(c chat.Call) chat.Hedge {
	if !c.Stream {
		return chat.Hedge{}
	}
	return r.Upstream.hedge()
}

// promptTokens is the prompt's size in tokens at the bytes a token the included window counts.
func (o *openedChat) promptTokens() int { return o.promptBytes / limits.IncludedWindowBytesPerToken }

func (o *openedChat) run(called context.Context, w *InProcess, h Handle, g Grant, reply http.ResponseWriter) Measured {
	cg, ok := g.(ChatGrant)
	if !ok {
		return unrunnable(reply)
	}
	cand, ok := o.candidate(cg.CandidateIndex)
	if !ok {
		return unrunnable(reply)
	}
	granted, ok := grantedFrom(cand.routes, slices.Concat(cg.Endpoints, cg.SlotBackups))
	ok = ok && len(cg.Endpoints) > 0
	if ok {
		granted, o.slotBackups = granted[:len(cg.Endpoints)], granted[len(cg.Endpoints):]
	}
	if !ok || cg.PromptBound <= 0 || cg.OneAttempt && !w.oneAttempt {
		return unrunnable(reply)
	}
	o.selectCandidate(cand)
	ctx := o.cuts.run
	defers := cg.DeferRefusal || cg.PodScheduling.EndsOnHandBack
	if !defers {
		defer o.record.finish()
	}
	if o.outlivesCut() {
		o.afterCut = newAfterCut(ctx, o.cuts.client, o.record)
		defer o.afterCut.stop()
		ctx = o.afterCut.ctx
	}
	if !cg.DeferRefusal {
		announceSuccessor(reply, o.successor)
	}
	rw := newReplyWriter(o.dialect.Errors(reply))
	if cg.Answer != nil {
		o.dropVeil()
		return answer(rw, *cg.Answer)
	}
	o.runStart = runStartOf(called)
	if o.veil != nil {
		if o.veil.veil == nil {
			scanned := time.Now()
			if m, failed := o.applyVeil(ctx, w, rw); failed {
				o.dropVeil()
				return m
			}
			o.veilTook = time.Since(scanned)
		} else {
			rw.Header().Set(HeaderPrivacyVeil, o.veil.header())
		}
		ctx = upstream.WithEgress(ctx, o.veil.veil.Egress)
	}
	if cg.OneAttempt {
		// why: scoped to the walk alone, so the Privacy Veil's filter calls above and the proof, count and sample
		// follow-ups below, which reach a vendor without resending the chat, stay outside it.
		ctx = upstream.WithAttempts(ctx, o.attempts(cg))
	}
	if o.record != nil {
		ctx = upstream.WithWatch(ctx, o.record.watch)
	}
	ctx = keypool.WithAffinity(ctx, keypool.Affinity{Seed: o.keySeed, HasSeed: o.hasKeySeed, UsePool: cg.UseKeyPool})
	var receiptID string
	if cg.EnclaveReceipt && w.sealing.ReceiptSigner != nil {
		receiptID = morsereceipt.NewReceiptID()
	}
	end := o.walk(ctx, w, granted, cg, rw, receiptID)
	a, got, e, m := end.a, end.got, end.e, end.m
	unsent := rw.unsent(got.callErr)
	keptAliveFailed := rw.keptAliveOn(got.callErr)
	unservedReply := unsent || keptAliveFailed
	if unservedReply && errors.Is(got.callErr, upstream.ErrEgressRefused) {
		o.dropVeil()
		if defers {
			o.record.finish()
		}
		return o.egressRefused(w, rw, m, got.callErr)
	}
	if !unservedReply && e.Outcome == measure.Completed {
		o.keepReply(w, a.veil)
	}
	m.Unserved = unservedReply && m.Cut == measure.NotCut && m.Health.Outcome.FailsOver() && m.Health.Outcome != health.Unattested && m.Health.Outcome != health.ContextOverflow
	if m.Unserved && a.defersRefusal(cg, got.callErr) {
		m.Deferred = true
		if refusal, wait, send := mappedRefusal(ctx, got.callErr); send {
			m.DeferredRefusal = &HeldRefusal{Error: refusal, Wait: wait}
		}
		return m
	}
	if defers {
		o.record.finish()
	}
	o.dropVeil()
	if unsent {
		rw.Header().Del(HeaderPrivacyVeil)
		clearWalkHeaders(rw.Header())
		refuse(ctx, rw, got.callErr)
	} else if keptAliveFailed {
		refuseAfterKeepalive(ctx, rw, o.reply(), got.callErr)
	}
	m.PrivacyVeil = o.veilMeasure
	if receiptID != "" && !unservedReply && got.callErr == nil && rw.statusCode() >= http.StatusOK && rw.statusCode() < http.StatusMultipleChoices {
		if signed, err := o.signReceipt(w, receiptID, end, rw); err == nil {
			m.MorseReceipt = &chat.ProvenReceipt{ID: receiptID, Raw: signed}
		} else {
			w.reports.Failed("morse-receipt", err)
		}
	}
	p := a.route.Upstream.count(a, e, got)
	switch {
	case got.unproven != nil && e.Outcome == measure.Completed:
		m.Follow, m.Counted = FollowCount, w.startProof(h, e, *got.unproven)
	case p != nil && p.tokens != nil && e.NeedsCount():
		m.Follow, m.Counted = FollowCount, w.startCount(h, p, cg.Figures)
	case p != nil && cg.Sample && e.Outcome == measure.Completed:
		m.Follow, m.Counted = FollowSample, w.startSample(h, p)
	}
	return m
}

func (o *openedChat) try(ctx context.Context, w *InProcess, a attempt, g ChatGrant, rw *replyWriter) (served, measure.Evidence, Measured) {
	ctx, usedKey := keypool.TrackKeyEnv(ctx)
	opened := time.Now()
	ctx, pressure := pressureOfAttempt(ctx, a)
	got := a.route.Upstream.serve(ctx, w, o, a, rw)
	returned := time.Now()
	if got.callErr == nil {
		rw.sendHeldHeaderOfAnEmptyReply()
	}
	end := chatEnding(ctx, got, rw)
	e := got.evidence(end, a, g)
	ec := w.earlierCall(a, g.AccountAlias, e, opened)
	e.CachedByEarlierCall = ec.cached
	e.EarlierPromptFloor = ec.promptFloor
	e.EarlierUncachedTokens = ec.uncachedSuffix
	m := Measured{Measurement: e.Measure(), Cut: end.cut(), Served: got.callErr == nil, Refusal: end.refusal(got.callErr), Endpoint: a.route.endpoint}
	setMeasuredEffort(&m, o.protocol.scheme == nil, a.call)
	m.Health = rw.observed(ctx, got.callErr, false, opened, returned)
	m.Health.PodPressure = pressure()
	m.Health.HandedBack = a.route.UltraPod && (!a.call.WaitOnPod || a.endsOnHandBack) && podstate.HandedBack(got.callErr)
	m.Health.SlotRefused = errors.Is(got.callErr, podstate.ErrSlotRefused)
	m.Health.Malformed = got.malformed && m.Health.Outcome == health.OK
	m.Health.Retries, m.Health.Hedges, m.Health.OutputTokens = got.attempts.Retries, got.attempts.Hedges, a.route.tokensAfterFirstByte(got.reported)
	if !got.firstAnswer.IsZero() {
		m.Timing = &RunTiming{FirstAnswer: got.firstAnswer.Sub(opened)}
	}
	refused, isRefusal := errors.AsType[upstream.Refused](got.callErr)
	if isRefusal && m.Health.Outcome == health.ContextOverflow {
		m.Health.Window = refused.Window
	}
	m.Health.QuotaRefused = isRefusal && m.Health.Outcome == health.UpstreamUnavailable && refused.QuotaRefused()
	m.Health.EndpointGone = isRefusal && m.Health.Outcome == health.UpstreamUnavailable && errors.Is(refused, apierr.ErrEndpointGone)
	if chunk, ok := errors.AsType[chat.ErrorChunk](got.callErr); ok {
		w.reports.UpstreamErrorChunk(a.call.Model, chunk.Code)
		m.Health.RequestRefused = m.Health.Outcome == health.UpstreamError && chunk.RefusesRequest()
	}
	classifySchemaOverload(ctx, got.callErr, &m.Health)
	if isRefusal && vendorFaults[m.Health.Recorded()] {
		reportVendorRefused(w.reports, string(a.route.model), refused.Host, refused.Status, refused.PlainCode, usedKey())
	}
	if m.Health.Outcome == health.Unreachable || m.Health.Outcome == health.Stalled {
		reportVendorUnanswered(w.reports, string(a.route.model), string(a.route.endpoint), m.Health.Outcome, !errors.Is(got.callErr, upstream.ErrNotSent), usedKey())
	}
	return got, e, m
}

var (
	errCompactionSealed        = apierr.Invalid(http.StatusBadRequest, "compaction_not_sealable", "Compaction is refused on e2ee models, because the proxy adds the compaction instruction and cannot read or change a sealed body. Fetch the instruction from GET /v1/compaction and send it as the last sealed user message of an ordinary chat request.")
	errNoMessages              = apierr.InvalidParameter("messages must hold at least one message: a chat with none gives the model nothing to answer.").Naming("messages")
	errOpenToolCall            = apierr.Invalid(http.StatusBadRequest, "compaction_open_tool_call", "The last message calls tools whose results are not in the request. Compact up to a turn whose tool calls all have results.")
	errLaunchNotCast           = fmt.Errorf("%w: the launch prompt is not the cast's", apierr.ErrUnavailable)
	errOwnNotCast              = fmt.Errorf("%w: the own character's rules are not the cast's", apierr.ErrUnavailable)
	errLaunchPromptSent        = apierr.Invalid(http.StatusBadRequest, "character_prompt_sent", "With X-Character-Content the proxy writes the character's prompt into the chat, so the system message must not open with it.")
	errExamplesNotChat         = apierr.InvalidParameter("X-Writer-Examples goes on POST /v1/chat/completions alone.")
	errExamplesSealed          = apierr.InvalidParameter("X-Writer-Examples goes on a chat request to a model whose messages the proxy can read, which no e2ee model's are.")
	errLaunchSystemSealed      = apierr.Invalid(http.StatusBadRequest, "character_prompt_sent", "With X-Character-Content the proxy writes the sealed system message of an e2ee chat, so send the chat's own additions as a user message.")
	errCharacterMessageTooLong = apierr.Invalid(http.StatusBadRequest, "message_too_long", fmt.Sprintf("A character chat's latest user message may be at most %d tokens, counted at %d bytes of text a token: %d bytes. Send a shorter message.", limits.CharacterMessageTokens, limits.IncludedWindowBytesPerToken, limits.CharacterMessageBytes))
)

func (Plain) admit(o *openedChat, cast chat.Cast) error {
	if err := o.underLaunch(cast); err != nil {
		return err
	}
	if o.writing != nil {
		req, err := o.call.ForWriter(*o.writing)
		if err != nil {
			return err
		}
		o.call.Request = req
	}
	count, err := o.call.MessageCount()
	if err != nil {
		return err
	}
	if count == 0 {
		return errNoMessages
	}
	o.character = o.played(cast)
	if o.character.Plays() {
		lastBytes, err := o.call.LastUserTextBytes()
		if err != nil {
			return err
		}
		if lastBytes > limits.CharacterMessageBytes {
			return errCharacterMessageTooLong
		}
	}
	o.asked = askedOutput(o.call.Request)
	o.promptBytes, err = o.call.PromptTextBytes()
	return err
}

// underLaunch opens a plaintext chat's system message with the launch's prompt, or puts the rules of the user's own
// character around it. A chat whose system message opens with a character's prompt already is refused: its client
// sent what the proxy writes.
func (o *openedChat) underLaunch(cast chat.Cast) error {
	if o.launch == nil && o.own == nil {
		return nil
	}
	text, _ := o.call.SystemText()
	switch played := cast.Plays(text).Kind; {
	case played == chat.CatalogCharacter, o.own != nil && played == chat.OwnCharacter:
		return errLaunchPromptSent
	}
	if o.own != nil {
		req, err := o.call.Request.UnderOwnFrame(*o.own)
		if err != nil {
			return err
		}
		o.call.Request = req
		return nil
	}
	req, err := o.call.Request.UnderSystemPrompt(o.launch.Prompt)
	if err != nil {
		return err
	}
	o.call.Request = req
	return nil
}

func (o *openedChat) compact(cast chat.Cast) error {
	if err := o.underLaunch(cast); err != nil {
		return err
	}
	o.asked = askedOutput(o.call.Request)
	compact, err := o.call.Request.AsCompaction(compaction.PromptWithin(o.asked))
	switch {
	case errors.Is(err, chat.ErrOpenToolCall):
		return errOpenToolCall
	case err != nil:
		return err
	}
	o.character = o.played(cast)
	if o.promptBytes, err = o.call.PromptTextBytes(); err != nil {
		return err
	}
	o.call.Request = compact
	return nil
}

func (u Plain) serve(ctx context.Context, w *InProcess, o *openedChat, a attempt, reply *replyWriter) served {
	var transcript *chat.Transcript
	if _, own := a.route.Tokens.(ModelTokenizer); own {
		transcript = chat.NewTranscript(transcriptLimit(a.call))
	}
	var clock *thinkingClock
	if a.route.ReasoningView.Hides() {
		clock = &thinkingClock{now: w.now, summarized: a.route.ReasoningView.Summarizes()}
	}
	var got served
	retry := chat.BusyRetry{Provider: u.Provider, Waits: a.waits, HedgeAfter: a.hedgeAfter, StallAfter: a.stallAfter, SkipHandBack: a.skipHandBack}
	rv := a.veil
	cut := newLimitCut(ctx, a.route, a.call)
	encoder := o.reply()
	if a.call.Stream {
		got = stream(ctx, reply, http.NewResponseController(reply), retry, a.call, transcript, clock, w.keepaliveEvery, rv, cut, encoder, a.usageCost)
	} else {
		got = complete(ctx, reply, retry, a.call, transcript, clock, rv, cut, encoder, a.usageCost)
	}
	got.transcript = transcript
	return got
}

func (Plain) count(a attempt, e measure.Evidence, got served) *pendingCount {
	count := &pendingCount{route: a.call.Model, evidence: e, call: a.call}
	switch tokens := a.route.Tokens.(type) {
	case ModelTokenizer:
		if got.transcript.Complete() {
			count.tokens, count.transcript = tokens, got.transcript
		}
	case EstimatingTokenizer:
		if e.Upstream.PromptTokens <= 0 {
			count.tokens = tokens
		}
	}
	return count
}

type served struct {
	reported          chat.Usage
	attempts          chat.Attempts
	reply             measure.Reply
	finish            chat.Finish
	unanswered        bool
	answer            measure.Answer
	malformed         bool
	writeErr, callErr error
	thought           thought
	firstAnswer       time.Time
	transcript        *chat.Transcript
	unproven          *unproven
	atLimit           bool
}

func (s served) evidence(end ending, a attempt, g ChatGrant) measure.Evidence {
	c, r := a.call, a.route
	attachments, attachmentBytes, err := c.Attachments()
	if err != nil {
		attachments, attachmentBytes = 0, 0
	}
	videoClips, _, videoErr := c.Videos()
	if videoErr != nil {
		videoClips = 0
	}
	return measure.Evidence{
		SealedWhole:        errors.Is(err, chat.ErrSealedBody),
		SealedHexBytes:     r.sealedHexBytes(c.Request),
		Outcome:            end.outcome(),
		Cut:                end.cut(),
		Unsent:             errors.Is(s.callErr, upstream.ErrNotSent),
		Upstream:           s.reported,
		PromptBytes:        c.Size() - attachmentBytes - pinBytes(c.Request),
		Attachments:        attachments,
		VideoClips:         videoClips,
		VideoTokensPerClip: r.Video.MaxTokensPerClip,
		PromptBound:        a.promptBound,
		Budgeted:           g.Budgeted,
		Reply:              s.reply,
		Finish:             s.finish,
		Unanswered:         s.unanswered,
		Answer:             s.answer,
		ReasoningRequested: c.Reasoned(r.Reasoning),
		HidesReasoning:     r.ReasoningView.Hides(),
		OutputLimit:        c.OutputLimit,
		ReplyBytesPerToken: g.Figures.ReplyBytesPerToken,
		ReasoningCap:       g.ReasoningCap,
		Thinking:           measure.ThinkingTime{Duration: s.thought.duration, Rate: g.Figures.ThinkingRate},
		ReasonedAgain:      s.thought.interleaved,
		AtLimit:            s.atLimit,
	}
}

func (r chatRoute) tokensAfterFirstByte(u chat.Usage) int {
	u = u.Normalized()
	if r.SilentWhileReasoning {
		return u.CompletionTokens - u.ReasoningTokens
	}
	return u.CompletionTokens
}

type thought struct {
	duration    time.Duration
	interleaved bool
}

type thinkingClock struct {
	now                     func() time.Time
	firstEvent, firstAnswer time.Time
	interleaved             bool
	summarized              bool
}

func (t *thinkingClock) startAtCall() {
	if t != nil {
		t.firstEvent = t.now()
	}
}

func (t *thinkingClock) observe(d chat.Delta) {
	if t == nil {
		return
	}
	at := t.now()
	if t.firstEvent.IsZero() {
		t.firstEvent = at
	}
	switch {
	case d.Answers() && t.firstAnswer.IsZero():
		t.firstAnswer = at
	case d.Reasons() && !t.firstAnswer.IsZero():
		t.interleaved = true
	}
}

func (t *thinkingClock) billed(d chat.Delta) (chat.Delta, bool) {
	if t == nil || !t.summarized || !d.Reasons() {
		return d, true
	}
	d.Reasoning = ""
	return d, d != chat.Delta{}
}

func (t *thinkingClock) thought() thought {
	if t == nil || t.firstEvent.IsZero() {
		return thought{}
	}
	return thought{duration: cmp.Or(t.firstAnswer, t.now()).Sub(t.firstEvent), interleaved: t.interleaved}
}

func stream(ctx context.Context, w *replyWriter, rc *http.ResponseController, prov chat.BusyRetry, c chat.Call, transcript *chat.Transcript, clock *thinkingClock, keepalive time.Duration, rv *replyVeil, cut *limitCut, encoder dialect.Encoder, price *keyBill) served {
	_, native := encoder.(dialect.ChatCompletions)
	sw := &sseWriter{eventStream: eventStream{w: w, rc: rc}, encoder: encoder, transcript: transcript, clock: clock, veil: rv, excludesReasoning: c.ExcludesReasoning(), price: price, holdUsage: native}
	stop := sw.keepAlive(ctx, keepalive)
	defer stop()
	reported, attempts, err := prov.Stream(ctx, c, cut.wrap(dropAfterFinish(sw.emitHoldingUsage)))
	err = sw.releaseUsage(reported, err)
	stop()
	err = stopped(err)
	if err == nil && sw.empty() {
		err = errEmptyReply
	}
	switch {
	case err == nil:
		sw.closeVeil()
		sw.done(reported)
	case sw.w.phase() == bodyBegun && ctx.Err() == nil && sw.err == nil:
		sw.closeVeil()
		sw.errorEvent()
	}
	return served{reported: reported, attempts: attempts, reply: measure.Streamed{Events: sw.delivered, VisibleBytes: sw.visible}, finish: sw.finish, unanswered: unanswered(sw.finish, sw.sent), answer: measure.AnswerOf(sw.answered, sw.unreadable), malformed: sw.calls.Malformed(sw.finish, c.Stops()), writeErr: sw.err, callErr: err, thought: clock.thought(), firstAnswer: sw.firstAnswer, atLimit: cut.atLimit()}
}

func complete(ctx context.Context, w http.ResponseWriter, prov chat.BusyRetry, c chat.Call, transcript *chat.Transcript, clock *thinkingClock, rv *replyVeil, cut *limitCut, encoder dialect.Encoder, price *keyBill) served {
	clock.startAtCall()
	body, tokens, attempts, err := whole(ctx, prov, c, cut)
	if err != nil {
		return served{reported: tokens, attempts: attempts, reply: measure.Buffered{}, answer: measure.NotAnswered, callErr: err, thought: clock.thought()}
	}
	w.Header().Set("Content-Type", "application/json")
	d := body.Delta()
	billed, _ := clock.billed(d)
	isUnanswered := unanswered(d.Finish, billed.Delivered())
	body, cost := applyWholeCost(w, body, price, tokens, isUnanswered)
	if isUnanswered {
		body = body.MarkUnanswered()
	}
	var calls chat.ToolCalls
	if d.ToolCalled {
		calls.Add(body)
	}
	vendorBytes := len(chunkBytes(body))
	body = rv.complete(body)
	if c.ExcludesReasoning() {
		body = body.WithoutReasoning()
	}
	n, writeErr := w.Write(encoder.Whole(body, tokens, cost))
	written := int64(n)
	if written > 0 {
		transcript.Add(billed)
	}
	measured := int(written)
	if rv != nil && written > 0 {
		measured = vendorBytes
	}
	return served{reported: tokens, attempts: attempts, reply: measure.Buffered{Bytes: measured}, finish: d.Finish, unanswered: unanswered(d.Finish, billed.Delivered()), answer: measure.AnswerOf(writeErr == nil && d.Answers(), d.Unreadable), malformed: calls.Malformed(d.Finish, c.Stops()), writeErr: writeErr, atLimit: cut.atLimit()}
}

var errDialectSealed = apierr.InvalidParameter("This route takes a plaintext request only. Send an end-to-end encrypted chat to POST /v1/chat/completions.")

func (w *InProcess) decode(raw []byte, p protocol, d dialect.Dialect) (dialect.Decoded, error) {
	if p.scheme != nil || p.err != nil {
		return dialect.Decoded{}, errDialectSealed
	}
	decoded, err := d.Decode(raw, func(model string) bool {
		_, known := w.chats[model]
		return known
	})
	if err != nil {
		return dialect.Decoded{}, contentRefusal(err)
	}
	return decoded, nil
}

func refuseV21(o Opening) error {
	if !o.PhalaE2EEV21 && slices.Contains(o.Header.Values(e2ee.HeaderVersion), e2ee.Version21) {
		return protocolRefusal(e2ee.ErrInvalidVersion)
	}
	if err := e2ee.CheckRequest(func(name string) []string { return o.Header.Values(name) }); err != nil {
		return protocolRefusal(err)
	}
	return nil
}
