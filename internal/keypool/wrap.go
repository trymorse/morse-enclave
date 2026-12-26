package keypool

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"morse/backend/internal/apierr"
	"morse/backend/internal/audio"
	"morse/backend/internal/chat"
	"morse/backend/internal/e2ee"
	"morse/backend/internal/health"
	"morse/backend/internal/media"
	"morse/backend/internal/openaicompat"
	"morse/backend/internal/speech"
	"morse/backend/internal/upstream"
	"morse/backend/internal/web"
)

func isClientSideFailure(ctx context.Context, err error, clientErr bool) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, upstream.ErrStalled) {
		return upstream.Lost(ctx)
	}
	return clientErr || ctx.Err() != nil || upstream.Lost(ctx)
}

// why: a key serves every model of its vendor, so EndpointGone, an in-stream request refusal, and Morph's
// cluster-wide 429 service_overloaded on a schema request are no fault of one key: none opens the key's circuit or
// moves the call to another key, which would be refused the same.
func classifyError(err error, began bool) health.Outcome {
	switch {
	case err == nil:
		return health.OK
	case errors.Is(err, apierr.ErrEndpointGone):
		return health.EndpointGone
	case !began && (refusesRequest(err) || errors.As(err, new(chat.SchemaOverload))):
		return health.ClientError
	}
	return health.Classify(health.Evidence{Err: err, Began: began})
}

func refusesRequest(err error) bool {
	chunk, ok := errors.AsType[chat.ErrorChunk](err)
	return ok && chunk.RefusesRequest()
}

func isUnretryableSealError(err error) bool {
	return errors.Is(err, chat.ErrSentOnce) || errors.Is(err, chat.ErrSealBroken) || errors.Is(err, e2ee.ErrNotApplied)
}

func (p *Pool) attemptLimit(ctx context.Context, orderLen int) int {
	if orderLen == 0 {
		return 0
	}
	if upstream.IsOneAttempt(ctx) {
		return 1
	}
	return min(orderLen, maxAttemptsPerRequest)
}

func (p *Pool) canFailOver(ctx context.Context, outcome health.Outcome, err error, began, noResend bool, attemptIdx, limit int) bool {
	if began || attemptIdx+1 >= limit {
		return false
	}
	if ctx.Err() != nil || upstream.Lost(ctx) || isUnretryableSealError(err) {
		return false
	}
	if noResend && !errors.Is(err, upstream.ErrNotSent) {
		return false
	}
	return failsOverKey(outcome)
}

type attemptResult[T any] struct {
	value     T
	began     bool
	clientErr bool
	noResend  bool
	err       error
}

func runPooled[T any](ctx context.Context, p *Pool, call func(slotIndex int, slot Slot) attemptResult[T]) (T, error) {
	order := p.order(AffinityOf(ctx))
	limit := p.attemptLimit(ctx, len(order))
	var (
		lastVal T
		lastErr error
	)
	for i := 0; i < limit; i++ {
		item := order[i]
		recordKeyEnv(ctx, item.slot.EnvName)
		res := call(item.index, item.slot)
		lastVal, lastErr = res.value, res.err
		if isClientSideFailure(ctx, res.err, res.clientErr) {
			return lastVal, lastErr
		}
		outcome := classifyError(res.err, res.began)
		p.recordOutcome(item, outcome)
		if res.err == nil || !p.canFailOver(ctx, outcome, res.err, res.began, res.noResend, i, limit) {
			return lastVal, lastErr
		}
		p.emit(&Event{
			Kind:       EventFailover,
			BaseEnv:    p.baseEnv,
			KeyEnv:     item.slot.EnvName,
			NextKeyEnv: order[i+1].slot.EnvName,
			Outcome:    outcome,
		})
	}
	return lastVal, lastErr
}

func WrapChat(pool *Pool, providers []chat.Provider) chat.Provider {
	if pool == nil || len(providers) <= 1 {
		if len(providers) == 1 {
			return providers[0]
		}
		return nil
	}
	base := &pooledChat{pool: pool, providers: providers}
	if _, ok := providers[0].(openaicompat.SettingsForwarder); ok {
		return &pooledChatForwarding{pooledChat: base}
	}
	return base
}

type pooledChat struct {
	pool      *Pool
	providers []chat.Provider
}

type pooledChatForwarding struct {
	*pooledChat
}

func (*pooledChatForwarding) ForwardsSettings() {}

func (c *pooledChat) Stream(ctx context.Context, call chat.Call, emit func(chat.Chunk) error) (chat.Usage, error) {
	return runPooled(ctx, c.pool, func(idx int, _ Slot) attemptResult[chat.Usage] {
		emitted := false
		emitFailed := false
		u, err := c.providers[idx].Stream(ctx, call, func(ch chat.Chunk) error {
			emitted = true
			if werr := emit(ch); werr != nil {
				emitFailed = true
				return werr
			}
			return nil
		})
		return attemptResult[chat.Usage]{value: u, began: emitted, clientErr: emitFailed, err: err}
	})
}

type completeReply struct {
	chunk chat.Chunk
	usage chat.Usage
}

func (c *pooledChat) Complete(ctx context.Context, call chat.Call) (chat.Chunk, chat.Usage, error) {
	got, err := runPooled(ctx, c.pool, func(idx int, _ Slot) attemptResult[completeReply] {
		ch, u, err := c.providers[idx].Complete(ctx, call)
		return attemptResult[completeReply]{value: completeReply{chunk: ch, usage: u}, err: err}
	})
	return got.chunk, got.usage, err
}

type v3Attester interface {
	AttestV3(ctx context.Context, nonce string, code bool) (chat.Attestation, error)
}

type perServerAttester interface {
	AttestPerServer(ctx context.Context, nonce string) (chat.Attestation, error)
}

type clientSealer interface {
	SealPromptForClient(sealed chat.E2EE, prompt string) (string, error)
}

func WrapVerbatim(pool *Pool, routes []chat.VerbatimRoute) chat.VerbatimRoute {
	if pool == nil || len(routes) <= 1 {
		if len(routes) == 1 {
			return routes[0]
		}
		return nil
	}
	base := &pooledVerbatim{pool: pool, primary: routes[0], routes: routes}
	v3, hasV3 := routes[0].(v3Attester)
	sess, hasSess := routes[0].(chat.Sessioner)
	seal, hasSeal := routes[0].(clientSealer)
	servers, hasServers := routes[0].(perServerAttester)
	switch {
	case hasSess && hasSeal:
		return &pooledVerbatimSessionSealer{pooledVerbatim: base, sess: sess, sealer: seal}
	case hasSess:
		return &pooledVerbatimSession{pooledVerbatim: base, sess: sess}
	case hasV3:
		return &pooledVerbatimV3{pooledVerbatim: base, v3: v3}
	case hasServers:
		return &pooledVerbatimPerServer{pooledVerbatim: base, servers: servers}
	case hasSeal:
		return &pooledVerbatimSealer{pooledVerbatim: base, sealer: seal}
	default:
		return base
	}
}

type pooledVerbatim struct {
	pool    *Pool
	primary chat.VerbatimRoute
	routes  []chat.VerbatimRoute
}

func (v *pooledVerbatim) Attest(ctx context.Context, nonce string) (chat.Attestation, error) {
	return v.primary.Attest(ctx, nonce)
}

func (v *pooledVerbatim) Speaks() *chat.Scheme { return v.primary.Speaks() }

func (v *pooledVerbatim) Check(req *chat.Request) error { return v.primary.Check(req) }

func (v *pooledVerbatim) SealPrompt(sealed chat.E2EE, prompt string) (string, error) {
	return v.primary.SealPrompt(sealed, prompt)
}

func (v *pooledVerbatim) OnBehalf() chat.Provider {
	providers := make([]chat.Provider, len(v.routes))
	for i, r := range v.routes {
		providers[i] = r.OnBehalf()
	}
	return WrapChat(v.pool, providers)
}

type trackingWriter struct {
	w      io.Writer
	failed *bool
}

func (tw trackingWriter) Write(p []byte) (int, error) {
	n, err := tw.w.Write(p)
	if err != nil {
		*tw.failed = true
	}
	return n, err
}

func (v *pooledVerbatim) Relay(ctx context.Context, c chat.Call, sealed chat.E2EE, begin func(chat.Relayed) io.Writer) (chat.Replied, error) {
	isV21 := false
	if params, ok := sealed.(e2ee.Params); ok && params.IsV21() {
		isV21 = true
	}
	return runPooled(ctx, v.pool, func(idx int, _ Slot) attemptResult[chat.Replied] {
		begun := false
		writeFailed := false
		replied, err := v.routes[idx].Relay(ctx, c, sealed, func(head chat.Relayed) io.Writer {
			begun = true
			return trackingWriter{w: begin(head), failed: &writeFailed}
		})
		return attemptResult[chat.Replied]{value: replied, began: begun, clientErr: writeFailed, noResend: isV21, err: err}
	})
}

func (v *pooledVerbatim) Receipt(ctx context.Context, id string) (json.RawMessage, error) {
	var lastErr error
	for _, r := range v.routes {
		raw, err := r.Receipt(ctx, id)
		if err == nil {
			return raw, nil
		}
		lastErr = err
		if !isReceiptMiss(err) {
			return nil, err
		}
	}
	return nil, lastErr
}

func isReceiptMiss(err error) bool {
	if errors.Is(err, chat.ErrReceiptNotFound) {
		return true
	}
	if refused, ok := errors.AsType[upstream.Refused](err); ok {
		return refused.Status == http.StatusNotFound || refused.Status == http.StatusForbidden
	}
	if apiErr, ok := errors.AsType[apierr.Error](err); ok {
		return apiErr.Status == http.StatusNotFound || apiErr.Status == http.StatusForbidden
	}
	return false
}

type pooledVerbatimV3 struct {
	*pooledVerbatim
	v3 v3Attester
}

func (v *pooledVerbatimV3) AttestV3(ctx context.Context, nonce string, code bool) (chat.Attestation, error) {
	return v.v3.AttestV3(ctx, nonce, code)
}

type pooledVerbatimPerServer struct {
	*pooledVerbatim
	servers perServerAttester
}

func (v *pooledVerbatimPerServer) AttestPerServer(ctx context.Context, nonce string) (chat.Attestation, error) {
	return v.servers.AttestPerServer(ctx, nonce)
}

type pooledVerbatimSession struct {
	*pooledVerbatim
	sess chat.Sessioner
}

func (v *pooledVerbatimSession) Session(ctx context.Context, id string) (json.RawMessage, error) {
	return v.sess.Session(ctx, id)
}

func (v *pooledVerbatimSession) ListSessions(ctx context.Context) ([]chat.ListedSession, error) {
	return v.sess.ListSessions(ctx)
}

type pooledVerbatimSealer struct {
	*pooledVerbatim
	sealer clientSealer
}

func (v *pooledVerbatimSealer) SealPromptForClient(sealed chat.E2EE, prompt string) (string, error) {
	return v.sealer.SealPromptForClient(sealed, prompt)
}

type pooledVerbatimSessionSealer struct {
	*pooledVerbatim
	sess   chat.Sessioner
	sealer clientSealer
}

func (v *pooledVerbatimSessionSealer) Session(ctx context.Context, id string) (json.RawMessage, error) {
	return v.sess.Session(ctx, id)
}

func (v *pooledVerbatimSessionSealer) ListSessions(ctx context.Context) ([]chat.ListedSession, error) {
	return v.sess.ListSessions(ctx)
}

func (v *pooledVerbatimSessionSealer) SealPromptForClient(sealed chat.E2EE, prompt string) (string, error) {
	return v.sealer.SealPromptForClient(sealed, prompt)
}

func WrapSealedTranscriber(pool *Pool, relays []chat.SealedTranscriber) chat.SealedTranscriber {
	if pool == nil || len(relays) <= 1 {
		if len(relays) == 1 {
			return relays[0]
		}
		return nil
	}
	base := &pooledSealedTranscriber{pool: pool, primary: relays[0], relays: relays}
	if v3, ok := relays[0].(v3Attester); ok {
		return &pooledSealedTranscriberV3{pooledSealedTranscriber: base, v3: v3}
	}
	return base
}

type pooledSealedTranscriber struct {
	pool    *Pool
	primary chat.SealedTranscriber
	relays  []chat.SealedTranscriber
}

func (t *pooledSealedTranscriber) Attest(ctx context.Context, nonce string) (chat.Attestation, error) {
	return t.primary.Attest(ctx, nonce)
}

func (t *pooledSealedTranscriber) Speaks() *chat.Scheme { return t.primary.Speaks() }

type sealedTranscriptReply struct {
	head chat.Relayed
	out  []byte
}

func (t *pooledSealedTranscriber) TranscribeSealed(ctx context.Context, contentType string, body []byte, sealed chat.E2EE) (chat.Relayed, []byte, error) {
	got, err := runPooled(ctx, t.pool, func(idx int, _ Slot) attemptResult[sealedTranscriptReply] {
		head, out, err := t.relays[idx].TranscribeSealed(ctx, contentType, body, sealed)
		return attemptResult[sealedTranscriptReply]{value: sealedTranscriptReply{head: head, out: out}, err: err}
	})
	return got.head, got.out, err
}

type pooledSealedTranscriberV3 struct {
	*pooledSealedTranscriber
	v3 v3Attester
}

func (t *pooledSealedTranscriberV3) AttestV3(ctx context.Context, nonce string, code bool) (chat.Attestation, error) {
	return t.v3.AttestV3(ctx, nonce, code)
}

func WrapImages(pool *Pool, gens []media.ImageGenerator) media.ImageGenerator {
	if pool == nil || len(gens) <= 1 {
		if len(gens) == 1 {
			return gens[0]
		}
		return nil
	}
	base := &pooledImages{pool: pool, primary: gens[0], gens: gens}
	_, cancels := gens[0].(media.Canceller)
	gated, isGated := gens[0].(media.FrameConsentGated)
	switch {
	case cancels && isGated:
		return &pooledImagesCancelGated{pooledImages: base, gated: gated}
	case cancels:
		return &pooledImagesCancel{pooledImages: base}
	case isGated:
		return &pooledImagesGated{pooledImages: base, gated: gated}
	default:
		return base
	}
}

type pooledImages struct {
	pool    *Pool
	primary media.ImageGenerator
	gens    []media.ImageGenerator
}

func (g *pooledImages) Spec() media.ImageSpec { return g.primary.Spec() }

func (g *pooledImages) CheckImages(req *media.ImageRequest) error { return g.primary.CheckImages(req) }

func (g *pooledImages) GenerateImages(ctx context.Context, req *media.ImageRequest) (media.Images, error) {
	return runPooled(ctx, g.pool, func(idx int, _ Slot) attemptResult[media.Images] {
		imgs, err := g.gens[idx].GenerateImages(ctx, req)
		return attemptResult[media.Images]{value: imgs, err: err}
	})
}

func (g *pooledImages) generateUntil(ctx context.Context, left <-chan struct{}, req *media.ImageRequest) (media.Images, error) {
	return runPooled(ctx, g.pool, func(idx int, _ Slot) attemptResult[media.Images] {
		imgs, err := g.gens[idx].(media.Canceller).GenerateImagesUntil(ctx, left, req)
		callerLeft := false
		select {
		case <-left:
			callerLeft = true
		default:
		}
		return attemptResult[media.Images]{value: imgs, clientErr: callerLeft, err: err}
	})
}

type pooledImagesCancel struct{ *pooledImages }

func (g *pooledImagesCancel) GenerateImagesUntil(ctx context.Context, left <-chan struct{}, req *media.ImageRequest) (media.Images, error) {
	return g.generateUntil(ctx, left, req)
}

type pooledImagesGated struct {
	*pooledImages
	gated media.FrameConsentGated
}

func (g *pooledImagesGated) FramesNeedConsent() bool { return g.gated.FramesNeedConsent() }

type pooledImagesCancelGated struct {
	*pooledImages
	gated media.FrameConsentGated
}

func (g *pooledImagesCancelGated) GenerateImagesUntil(ctx context.Context, left <-chan struct{}, req *media.ImageRequest) (media.Images, error) {
	return g.generateUntil(ctx, left, req)
}

func (g *pooledImagesCancelGated) FramesNeedConsent() bool { return g.gated.FramesNeedConsent() }

func WrapSearch(pool *Pool, searchers []web.Searcher) web.Searcher {
	if pool == nil || len(searchers) <= 1 {
		if len(searchers) == 1 {
			return searchers[0]
		}
		return nil
	}
	return &pooledSearch{pool: pool, searchers: searchers}
}

type pooledSearch struct {
	pool      *Pool
	searchers []web.Searcher
}

func (s *pooledSearch) Search(ctx context.Context, req *web.SearchRequest) (web.Results, error) {
	return runPooled(ctx, s.pool, func(idx int, _ Slot) attemptResult[web.Results] {
		res, err := s.searchers[idx].Search(ctx, req)
		return attemptResult[web.Results]{value: res, err: err}
	})
}

func WrapFetch(pool *Pool, fetchers []web.Fetcher) web.Fetcher {
	if pool == nil || len(fetchers) <= 1 {
		if len(fetchers) == 1 {
			return fetchers[0]
		}
		return nil
	}
	return &pooledFetch{pool: pool, fetchers: fetchers}
}

type pooledFetch struct {
	pool     *Pool
	fetchers []web.Fetcher
}

func (f *pooledFetch) Fetch(ctx context.Context, req *web.FetchRequest) (web.Page, error) {
	return runPooled(ctx, f.pool, func(idx int, _ Slot) attemptResult[web.Page] {
		page, err := f.fetchers[idx].Fetch(ctx, req)
		return attemptResult[web.Page]{value: page, err: err}
	})
}

func WrapTranscriber(pool *Pool, transcribers []audio.Transcriber) audio.Transcriber {
	if pool == nil || len(transcribers) <= 1 {
		if len(transcribers) == 1 {
			return transcribers[0]
		}
		return nil
	}
	return &pooledTranscriber{pool: pool, transcribers: transcribers}
}

type pooledTranscriber struct {
	pool         *Pool
	transcribers []audio.Transcriber
}

func (t *pooledTranscriber) Transcribe(ctx context.Context, req *audio.Request) (audio.Transcript, error) {
	return runPooled(ctx, t.pool, func(idx int, _ Slot) attemptResult[audio.Transcript] {
		tr, err := t.transcribers[idx].Transcribe(ctx, req)
		return attemptResult[audio.Transcript]{value: tr, err: err}
	})
}

func WrapSpeaker(pool *Pool, speakers []speech.Speaker) speech.Speaker {
	if pool == nil || len(speakers) <= 1 {
		if len(speakers) == 1 {
			return speakers[0]
		}
		return nil
	}
	return &pooledSpeaker{pool: pool, speakers: speakers}
}

type pooledSpeaker struct {
	pool     *Pool
	speakers []speech.Speaker
}

func (s *pooledSpeaker) Speak(ctx context.Context, req *speech.Request) (speech.Audio, error) {
	return runPooled(ctx, s.pool, func(idx int, _ Slot) attemptResult[speech.Audio] {
		aud, err := s.speakers[idx].Speak(ctx, req)
		return attemptResult[speech.Audio]{value: aud, err: err}
	})
}
