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
	"io"
	"net/http"
	"slices"
	"time"

	"morse/backend/internal/affinity"
	"morse/backend/internal/apierr"
	"morse/backend/internal/billing/measure"
	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
	"morse/backend/internal/compaction"
	"morse/backend/internal/consoles"
	"morse/backend/internal/dialect"
	"morse/backend/internal/e2ee"
	"morse/backend/internal/e2ee/ehbp"
	"morse/backend/internal/health"
	"morse/backend/internal/keypool"
	"morse/backend/internal/morsereceipt"
	"morse/backend/internal/openaicompat"
	"morse/backend/internal/phala"
	"morse/backend/internal/plans/limits"
	"morse/backend/internal/tokenizer"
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
	IgnoresOutputLimit   bool
	Counter              *tokenizer.Tokenizer
	model                catalog.ModelID
	endpoint             catalog.EndpointID
	attester             string
	speaks               *chat.Scheme
	tier                 catalog.Tier
	retention            catalog.Retention
	order                int
	aliased              bool
	// onBehalf marks a route derived from a sealed one for a key's plaintext chat, which the relay re-derives.
	onBehalf bool
}

func (c Chat) route(model catalog.ModelID, vendor Model) chatRoute {
	return chatRoute{ChatTerms: c.ChatTerms, Upstream: c.Upstream, Reasoning: c.Reasoning, ReasoningUncapped: c.ReasoningUncapped, SilentWhileReasoning: c.SilentWhileReasoning, IgnoresOutputLimit: c.IgnoresOutputLimit, Counter: c.Counter, model: model, endpoint: vendor.Endpoint, attester: vendor.Attester, speaks: c.Upstream.Speaks(), tier: vendor.Tier, retention: vendor.Retention, order: vendor.Order}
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
	routes        []chatRoute
	first         chatRoute
	protocol      protocol
	call          chat.Call
	asked         int
	launch        *chat.Launch
	own           *chat.OwnFrame
	writing       *chat.Writing
	promptComment []byte
	character     chat.Character
	promptBytes   int
	// afterCut is set while a reply sealed whole runs (see outlivesCut).
	afterCut *afterCut
	record   *cutRecord
	// veil is set on a chat that asked for the Privacy Veil, from /open until its run ends, and veilMeasure once it ran.
	veil         *openedVeil
	veilMeasure  *VeilMeasure
	veilEntities int
	runStart     time.Time
	veilTook     time.Duration
	dialect      dialect.Dialect
	reply        func() dialect.Encoder
	relayNamed   bool
	ownCacheKey  func(catalog.EndpointID) string
	keySeed      [32]byte
	hasKeySeed   bool
	successor    string
	reqMethod    string
	reqPath      string
	// why: hashed only when a receipt is signed, so the open never waits on it. The door's fallback seals these bytes
	// in place after the open, but only once it has cut this chat, which then signs no receipt.
	reqBody      []byte
	reqNonce     string
	reqTransport string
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
	p := protocolOf(o.Header.Get)
	if o.KeyCaller && p.scheme != nil {
		return nil, catalog.ErrKeyE2EE
	}
	if err := refuseV21(o); err != nil {
		return nil, err
	}
	sent := o.rawBody
	if sent == nil && o.Body != nil {
		read, err := io.ReadAll(o.Body)
		if err != nil {
			return nil, contentRefusal(err)
		}
		sent, o.Body = read, bytes.NewReader(read)
	}
	var rawBody []byte
	if d.Native() {
		rawBody = sent
	}
	reply := func() dialect.Encoder { return dialect.ChatCompletions{} }
	if !d.Native() {
		decoded, err := w.decode(sent, p, d)
		if err != nil {
			return nil, err
		}
		rawBody, o.Body, reply = decoded.Body, bytes.NewReader(decoded.Body), decoded.Reply
	}
	req, err := requestOfWithRaw(o.Body, rawBody, p)
	if err != nil {
		return nil, err
	}
	name, known := w.chats[req.Model]
	if !known {
		return nil, apierr.ErrModelNotFound
	}
	veilAsk, err := w.veilAsk(o, p, req)
	if err != nil {
		return nil, err
	}
	var want providerAsk
	var wantErr error
	if p.scheme == nil {
		req = req.Without(privacyVeilField)
		if _, retired := w.retired[req.Model]; retired {
			req = asRetiredNameWasServed(name, req)
		}
		want, wantErr = floorOf(req)
	}
	ask := askOf(p, o.KeyCaller, req)
	var digest affinity.Digest
	var byOpening bool
	if o.inTheClear(ask) {
		digest, byOpening = affinity.DigestOf(req)
	}
	routes, err := name.reach(p, ask, compaction, want, o.KeyFloor)
	if err != nil && ask == askLooksSealed {
		return nil, hintedHexOnly(err)
	}
	if err != nil {
		return nil, err
	}
	var settings []string
	switch {
	case p.scheme != nil:
		if err = sealedQuantizations(req, p); err != nil {
			return nil, err
		}
	case wantErr != nil:
		return nil, wantErr
	default:
		if routes, err = narrowed(routes, plaintextNarrowings(name, req, want, o, compaction, &settings)); err != nil {
			return nil, err
		}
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
	route := routes[0]
	keySeed, hasKeySeed := keyAffinityOf(o, name.model, req)
	reqTransport, reqNonce := receiptRequestMeta(o)
	oc := &openedChat{cuts: newCuts(), routes: routes, first: route, protocol: p, call: chat.Call{Request: req, RouteEffort: route.DefaultReasoningEffort, Efforts: route.ReasoningEfforts, Settings: settings, CarryReasoning: !o.KeyCaller && p.scheme == nil && req.CarriesReasoning(), AdmitsE2EEV21: o.PhalaE2EEV21}, launch: o.Launch, own: o.Own, writing: o.Writing, dialect: d, reply: reply,
		relayNamed: o.inTheClear(ask), ownCacheKey: w.ownCacheKey(o, ask, name.model, req), keySeed: keySeed, hasKeySeed: hasKeySeed, successor: w.retired[req.Model],
		reqMethod: cmp.Or(o.Method, http.MethodPost), reqPath: cmp.Or(o.Path, "/v1/chat/completions"), reqBody: sent, reqNonce: reqNonce, reqTransport: reqTransport}
	switch {
	case w.phalaPinsRequired && p.scheme == e2ee.Scheme && !phala.PinsSessions(req):
		err = phala.ErrSessionsRequired
	case compaction:
		err = oc.compact(o.Cast)
	default:
		err = route.Upstream.admit(oc, o.Cast)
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
	oc.record = newCutRecord(w.cutRecord, string(name.model), p)
	var sealedNonce string
	if params, ok := p.params.(e2ee.Params); ok {
		if err := w.nonces.admit(params, w.now()); err != nil {
			return nil, protocolRefusal(err)
		}
		sealedNonce = params.Nonce()
	}
	attachments, attachmentBytes, _ := oc.call.Attachments()
	h := w.keep(o, oc)
	oc.record.kept(h)
	admission := ChatAdmission{
		admitted: admitted{h}, Model: name.model, Candidates: endpointsOf(routes), Affinity: digest, ByOpening: byOpening, MaxPrice: want.maxPrice, OnBehalf: route.onBehalf,
		PromptSize: oc.call.Size(), PromptBytes: limits.KibibytesCovering(oc.promptBytes), TextMessages: textMessages(oc.call, couldFitSmallerWindow(routes, oc.call.Size())), PromptCounted: promptCounted(oc.call), OutputAsked: oc.asked,
		Stream: req.Stream, Compaction: compaction, Character: oc.character, SealedNonce: sealedNonce, PinBytes: pinBytes(req),
		Attachments: attachments, AttachmentBytes: attachmentBytes, CreditsOnly: o.creditsOnly,
	}
	if oc.veil != nil {
		admission.PrivacyVeil = oc.veil.admission()
	}
	return admission, nil
}

// A narrowing cuts a request's routes to those that can serve it, and refuses the request when it leaves none.
type narrowing func([]chatRoute) ([]chatRoute, error)

// narrowed runs each narrowing on what the one before left, and stops at the first refusal.
func narrowed(routes []chatRoute, steps []narrowing) ([]chatRoute, error) {
	var err error
	for _, step := range steps {
		if routes, err = step(routes); err != nil {
			return nil, err
		}
	}
	return routes, nil
}

// keeping is the narrowing that, when it applies, keeps the routes keep admits and refuses with refuse(routes) when it
// keeps none.
func keeping(applies bool, keep func(chatRoute) bool, refuse func([]chatRoute) error) narrowing {
	return func(routes []chatRoute) ([]chatRoute, error) {
		if !applies {
			return routes, nil
		}
		kept := slices.DeleteFunc(slices.Clone(routes), func(r chatRoute) bool { return !keep(r) })
		if len(kept) == 0 {
			return nil, refuse(routes)
		}
		return kept, nil
	}
}

// plaintextNarrowings are the narrowings of a plaintext chat, in the order they refuse. The last three apply to a key's
// chat alone, and the first of them reads the call's settings into settings. A sealed chat is forwarded verbatim, so
// none applies to it.
func plaintextNarrowings(name chatName, req *chat.Request, want providerAsk, o Opening, compaction bool, settings *[]string) []narrowing {
	steps := []narrowing{
		func(routes []chatRoute) ([]chatRoute, error) {
			return name.atFloor(routes, want.floor, o.KeyCaller)
		},
		withoutUnsealable(req),
		func(routes []chatRoute) ([]chatRoute, error) { return want.narrow(name, routes, o.KeyFloor) },
	}
	if o.KeyCaller && !compaction {
		steps = append(steps, func(routes []chatRoute) ([]chatRoute, error) {
			var err error
			if *settings, err = openaicompat.SettingsOf(req, o.KeySettings, consoles.Of(o.CallerHost)); err != nil {
				return nil, err
			}
			return narrowed(routes, append([]narrowing{forwardingSettings(*settings), honouringResponseFormat(req)}, takingSampling(*settings)...))
		}, takingTools(req), takingAForcedTool(req), readingImages(req))
	}
	return steps
}

// forwardingSettings keeps the routes whose provider sends a call's settings to its host, or every route when the call
// has none, and refuses the call when no route sends them.
func forwardingSettings(settings []string) narrowing {
	return keeping(len(settings) > 0, func(r chatRoute) bool {
		plain, ok := r.Upstream.(Plain)
		_, forwards := plain.Provider.(openaicompat.SettingsForwarder)
		return ok && forwards
	}, func([]chatRoute) error { return openaicompat.SettingsRefusal(settings[0]) })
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

func takingSampling(settings []string) []narrowing {
	var steps []narrowing
	for _, name := range settings {
		if setting, ok := catalog.ParseSamplingSetting(name); ok {
			steps = append(steps, keeping(true, func(r chatRoute) bool { return r.Sampling.Takes(setting) }, func([]chatRoute) error { return openaicompat.SettingsRefusal(name) }))
		}
	}
	return steps
}

func honouringResponseFormat(req *chat.Request) narrowing {
	format, asked := openaicompat.ResponseFormatOf(req)
	return keeping(asked, func(r chatRoute) bool { return r.ResponseFormats.Honours(format) }, func([]chatRoute) error { return openaicompat.ResponseFormatRefusal(format) })
}

// takingTools keeps the routes that send a key's chat its tools when the chat lets the model call one, and refuses the
// chat when every route of its model is served without tools (tools false). Such a route drops a chat's tools, so the
// model would answer in prose a call it was asked to make, and an agent waiting on a tool call would never see one. A
// chat whose tool_choice is "none" lets the model call nothing, so its tools are dropped as before.
func takingTools(req *chat.Request) narrowing {
	return keeping(callsTools(req), func(r chatRoute) bool { return !r.NoTools }, func([]chatRoute) error { return toolsRefusal(req.Model) })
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
	return keeping(forcesATool(req), func(r chatRoute) bool { return !r.RefusesForcedTool }, func([]chatRoute) error {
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

// readingImages keeps the routes whose model reads images when a key's chat sends one, and refuses the chat, naming
// what the model reads, when none does: its host would refuse the image in words that name neither, or drop it.
func readingImages(req *chat.Request) narrowing {
	return keeping(sendsImage(req), func(r chatRoute) bool { return r.Inputs.Reads(catalog.ModalityImage) }, func(routes []chatRoute) error {
		return apierr.Invalid(http.StatusBadRequest, "unsupported_input",
			fmt.Sprintf("This request's messages carry an image, and %s reads %s only (its input_modalities in GET /v1/models). Send the request without image parts, or to a model whose input_modalities include image.", req.Model, routes[0].Inputs)).Naming("messages")
	})
}

// requestOf reads a request from its body, or, when its scheme seals the body whole, from its clear headers:
// the body is then ciphertext the worker relays unread.
func requestOf(body io.Reader, p protocol) (*chat.Request, error) {
	return requestOfWithRaw(body, nil, p)
}

func requestOfWithRaw(body io.Reader, rawBody []byte, p protocol) (*chat.Request, error) {
	if p.scheme == nil || !p.scheme.SealsBody {
		var (
			req *chat.Request
			err error
		)
		if rawBody != nil {
			req, err = chat.ParseRequestBytes(rawBody)
		} else {
			req, err = chat.ParseRequest(body)
		}
		if err != nil {
			return nil, contentRefusal(err)
		}
		return req, nil
	}
	if p.err != nil {
		return nil, protocolRefusal(p.err)
	}
	raw := rawBody
	if raw == nil {
		var err error
		raw, err = io.ReadAll(body)
		if err != nil {
			return nil, contentRefusal(err)
		}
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
	// veil restores this call's reply. The attempt takes it when the walk starts the try, so a try that outlives the
	// run never reads the chat's veil after the run drops it.
	veil      *replyVeil
	usageCost *keyBill
}

// attempt is the call on r. Only the last endpoint waits out a busy refusal, and only one whose hedge has no next
// endpoint to go to hedges in place.
func (o *openedChat) attempt(r chatRoute, g ChatGrant, last, hedgesInPlace bool) attempt {
	c := o.call
	c.RouteEffort, c.Efforts, c.OutputLimit = r.DefaultReasoningEffort, r.ReasoningEfforts, r.clamp(g.OutputLimit, o.asked)
	c.CacheKey = o.cacheKey(r, g)
	a := attempt{route: r, call: c, promptBound: g.PromptBound, veil: o.veil.reply(), usageCost: o.usageCost(g)}
	if last {
		a.waits = r.Upstream.busyWaits()
	}
	h := r.hedge(c)
	a.stallAfter = h.Stall(o.promptTokens())
	if hedgesInPlace {
		a.hedgeAfter = h.Wait(o.promptTokens())
	}
	return a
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

func (w *InProcess) ownCacheKey(o Opening, ask chatAsk, model catalog.ModelID, req *chat.Request) func(catalog.EndpointID) string {
	if !o.inEnclave() || o.KeyCaller || ask != askPlain {
		return nil
	}
	partition, err := base64.RawURLEncoding.DecodeString(o.veilPartition)
	if err != nil {
		return nil
	}
	digest, byOpening := affinity.DigestOf(req)
	if !byOpening {
		return nil
	}
	return func(endpoint catalog.EndpointID) string {
		return w.sealing.cacheKey().CacheKey(w.now(), endpoint, model, partition, digest)
	}
}

func keyAffinityOf(o Opening, model catalog.ModelID, req *chat.Request) ([32]byte, bool) {
	if affinity.OptedOut(req) {
		return [32]byte{}, false
	}
	if d, _ := affinity.DigestOf(req); !d.IsZero() {
		return keypool.SeedFromDigest(string(model), d), true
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
	granted, ok := o.granted(cg.Endpoints)
	if !ok || cg.PromptBound <= 0 || cg.OneAttempt && !w.oneAttempt {
		return unrunnable(reply)
	}
	ctx := o.cuts.run
	defer o.record.finish()
	if o.outlivesCut() {
		o.afterCut = newAfterCut(ctx, o.cuts.client, o.record)
		defer o.afterCut.stop()
		ctx = o.afterCut.ctx
	}
	announceSuccessor(reply, o.successor)
	rw := newReplyWriter(o.dialect.Errors(reply))
	o.runStart = runStartOf(called)
	if o.veil != nil {
		defer o.dropVeil()
		scanned := time.Now()
		if m, failed := o.applyVeil(ctx, w, rw); failed {
			return m
		}
		o.veilTook = time.Since(scanned)
		ctx = upstream.WithEgress(ctx, o.veil.veil.Egress)
	}
	if cg.OneAttempt {
		// why: scoped to the walk alone, so the Privacy Veil's filter calls above and the proof, count and sample
		// follow-ups below, which reach a vendor without resending the chat, stay outside it.
		ctx = upstream.WithOneAttempt(ctx)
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
	if unsent && errors.Is(got.callErr, upstream.ErrEgressRefused) {
		return o.egressRefused(w, rw, m)
	}
	if !unsent && e.Outcome == measure.Completed {
		o.keepReply(w, a.veil)
	}
	m.Unserved = unsent && m.Cut == measure.NotCut && m.Health.Outcome.FailsOver() && m.Health.Outcome != health.Unattested && m.Health.Outcome != health.ContextOverflow
	if unsent {
		rw.Header().Del(HeaderPrivacyVeil)
		refuse(ctx, rw, got.callErr)
	}
	m.PrivacyVeil = o.veilMeasure
	if receiptID != "" && !unsent && got.callErr == nil && end.rw != nil && end.rw.statusCode() >= http.StatusOK && end.rw.statusCode() < http.StatusMultipleChoices {
		if signed, err := o.signReceipt(w, receiptID, end); err == nil {
			m.MorseReceipt = &chat.ProvenReceipt{ID: receiptID, Raw: signed}
		} else {
			w.reports.Failed("morse-receipt", err)
		}
	}
	p := a.route.Upstream.count(a, e, got)
	switch {
	case got.unproven != nil && e.Outcome == measure.Completed:
		m.Follow, m.Counted = FollowCount, w.startProof(h, e, *got.unproven)
	case p != nil && p.count != nil && e.NeedsCount():
		m.Follow, m.Counted = FollowCount, w.startCount(h, p, cg.Figures)
	case p != nil && cg.Sample && e.Outcome == measure.Completed:
		m.Follow, m.Counted = FollowSample, w.startSample(h, p)
	}
	return m
}

func (o *openedChat) try(ctx context.Context, w *InProcess, a attempt, g ChatGrant, rw *replyWriter) (served, measure.Evidence, Measured) {
	ctx, usedKey := keypool.TrackKeyEnv(ctx)
	opened := time.Now()
	got := a.route.Upstream.serve(ctx, w, o, a, rw)
	returned := time.Now()
	if got.callErr == nil {
		rw.sendHeldHeaderOfAnEmptyReply()
	}
	end := endingOf(ctx, got.writeErr, got.callErr)
	if got.attempts.Refused {
		// The retry loop held a busy refusal, which Anthropic sends inside a 200 stream with no status, so no
		// upstream.Refused names it.
		end = verdictOf(got.callErr)
	}
	e := got.evidence(end, a, g)
	m := Measured{Measurement: e.Measure(), Cut: end.cut(), Served: got.callErr == nil, Refusal: end.refusal(got.callErr), Endpoint: a.route.endpoint}
	m.Health = rw.observed(ctx, got.callErr, false, opened, returned)
	m.Health.Malformed = got.malformed && m.Health.Outcome == health.OK
	m.Health.Retries, m.Health.Hedges, m.Health.OutputTokens = got.attempts.Retries, got.attempts.Hedges, a.route.tokensAfterFirstByte(got.reported)
	if !got.firstAnswer.IsZero() {
		m.Timing = &RunTiming{FirstAnswer: got.firstAnswer.Sub(opened)}
	}
	refused, isRefusal := errors.AsType[upstream.Refused](got.callErr)
	if isRefusal && vendorFaults[m.Health.Outcome] {
		reportVendorRefused(w.reports, string(a.route.model), refused.Host, refused.Status, refused.PlainCode, usedKey())
	}
	if m.Health.Outcome == health.Unreachable || m.Health.Outcome == health.Stalled {
		reportVendorUnanswered(w.reports, string(a.route.model), string(a.route.endpoint), m.Health.Outcome, !errors.Is(got.callErr, upstream.ErrNotSent), usedKey())
	}
	if isRefusal && m.Health.Outcome == health.ContextOverflow {
		m.Health.Window = refused.Window
	}
	m.Health.QuotaRefused = isRefusal && m.Health.Outcome == health.UpstreamUnavailable && refused.QuotaRefused()
	if chunk, ok := errors.AsType[chat.ErrorChunk](got.callErr); ok {
		w.reports.UpstreamErrorChunk(a.call.Model, chunk.Code)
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
		req, err := o.call.Request.WithExamples(o.writing.Examples)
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
	if a.route.Counter != nil {
		transcript = chat.NewTranscript(transcriptLimit(a.call))
	}
	var clock *thinkingClock
	if a.route.ReasoningView.Hides() {
		clock = &thinkingClock{now: w.now, summarized: a.route.ReasoningView.Summarizes()}
	}
	var got served
	retry := chat.BusyRetry{Provider: u.Provider, Waits: a.waits, HedgeAfter: a.hedgeAfter, StallAfter: a.stallAfter}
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
	if got.transcript.Complete() {
		count.count, count.transcript = a.route.Counter.Count, got.transcript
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
	return measure.Evidence{
		SealedWhole:        errors.Is(err, chat.ErrSealedBody),
		Outcome:            end.outcome(),
		Cut:                end.cut(),
		Unsent:             errors.Is(s.callErr, upstream.ErrNotSent),
		Upstream:           s.reported,
		PromptBytes:        c.Size() - attachmentBytes - pinBytes(c.Request),
		Attachments:        attachments,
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
	sw := &sseWriter{eventStream: eventStream{w: w, rc: rc}, encoder: encoder, transcript: transcript, clock: clock, veil: rv, excludesReasoning: c.ExcludesReasoning(), price: price}
	stop := func() {}
	if clock != nil {
		stop = sw.keepAlive(ctx, keepalive)
	}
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
	body = costed(body, price, tokens, unanswered(d.Finish, billed.Delivered()))
	if unanswered(d.Finish, billed.Delivered()) {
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
	n, writeErr := w.Write(encoder.Whole(body, tokens))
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
