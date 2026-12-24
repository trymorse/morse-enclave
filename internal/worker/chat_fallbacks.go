package worker

import (
	"cmp"
	"errors"
	"net/http"
	"slices"

	"morse/backend/internal/apierr"
	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
	"morse/backend/internal/morsereceipt"
	"morse/backend/internal/openaicompat"
)

const (
	HeaderFallbackUsed = "X-Fallback-Used"
	HeaderFallbackFrom = "X-Morse-Fallback-From"
)

func clearWalkHeaders(h http.Header) {
	h.Del(HeaderTier)
	h.Del(HeaderDroppedParameters)
	h.Del(HeaderModelSuccessor)
	h.Del(HeaderFallbackUsed)
	h.Del(HeaderFallbackFrom)
	h.Del(morsereceipt.HeaderReceiptID)
}

func attachFallbacks(admission *ChatAdmission, surviving []openedCandidate, primaryErr error) {
	if primaryErr != nil {
		r := refusalWire(primaryErr)
		admission.PrimaryRefusal = &r
	}
	admission.Fallbacks = make([]ChatFallback, len(surviving))
	for i, c := range surviving {
		admission.Fallbacks[i] = ChatFallback{
			Model:              c.model,
			Candidates:         endpointsOf(c.routes),
			LastResort:         lastResorts(c.routes),
			PodExcludedBy:      c.podExcludedBy,
			OnBehalf:           c.routes[0].onBehalf,
			VideoTokensPerClip: maxVideoTokensPerClip(c.routes),
			RequestedAt:        c.requestedAt,
		}
	}
}

type openedCandidate struct {
	model              catalog.ModelID
	requested          string
	routes             []chatRoute
	settings           []string
	droppedParameters  []string
	podSamplingDiffers bool
	podExcludedBy      PodExclusion
	ultra1214Differs   bool
	successor          string
	keySeed            [32]byte
	hasKeySeed         bool
	ownCacheKey        func(catalog.EndpointID) string
	requestedAt        int
	retiredJSONObject  bool
}

type candidateOpenCtx struct {
	req        *chat.Request
	p          protocol
	ask        chatAsk
	want       providerAsk
	wantErr    error
	o          Opening
	compaction bool
	aff        chatAffinity
}

func resolveChatModels(req *chat.Request, p protocol, o Opening, compaction bool) ([]string, error) {
	if p.scheme != nil {
		if openaicompat.IsMultiModel(req) {
			return nil, openaicompat.ErrModelsSealed
		}
		if req.Model == "" {
			return nil, apierr.InvalidParameter("model is required.").Naming("model")
		}
		return []string{req.Model}, nil
	}
	allowFallbacks := o.KeyCaller && o.ModelFallbacks && !compaction
	return openaicompat.ModelsOf(req, allowFallbacks)
}

func (w *InProcess) narrowCandidates(modelIDs []string, c candidateOpenCtx) (surviving []openedCandidate, primaryErr error, err error) {
	surviving = make([]openedCandidate, 0, len(modelIDs))
	var firstErr error
	recordErr := func(idx int, e error) {
		if idx == 0 && primaryErr == nil {
			primaryErr = e
		}
		if firstErr == nil {
			firstErr = e
		}
	}
	for idx, rawModel := range modelIDs {
		cand, cerr := w.narrowOneCandidate(idx, rawModel, c)
		if cerr != nil {
			if c.wantErr != nil && errors.Is(cerr, c.wantErr) {
				return nil, nil, cerr
			}
			recordErr(idx, cerr)
			continue
		}
		surviving = append(surviving, cand)
	}
	if len(surviving) == 0 {
		return nil, nil, cmp.Or[error](primaryErr, firstErr, apierr.ErrModelNotFound)
	}
	return surviving, primaryErr, nil
}

func (w *InProcess) narrowOneCandidate(idx int, rawModel string, c candidateOpenCtx) (openedCandidate, error) {
	name, known := w.chatFor(rawModel, c.o.KeyCaller)
	if !known {
		return openedCandidate{}, apierr.ErrModelNotFound
	}
	successor := w.retired[rawModel]
	if next, moved := w.standIn(name, c); moved {
		name, successor = next, string(next.model)
	}
	sealedAsk := c.p.scheme != nil || c.ask == askSealed || c.ask == askLooksSealed
	targetName, targetID, ultra1214Differs := w.ultra1214Target(name, max(c.o.KeyFloor, c.want.floor), sealedAsk)
	if ultra1214Differs && c.o.Ultra1214Cutover {
		name = targetName
		successor = targetID
	}
	candReq := c.req.WithModel(rawModel)
	retiredJSONObject := false
	if c.p.scheme == nil {
		if _, retired := w.retired[rawModel]; retired {
			adjusted := asRetiredNameWasServed(name, candReq)
			retiredJSONObject = adjusted != candReq
			candReq = adjusted
		}
	}
	routes, err := name.reach(c.p, c.ask, c.compaction, c.want, c.o.KeyFloor)
	if err != nil && c.ask == askLooksSealed {
		return openedCandidate{}, hintedHexOnly(err)
	}
	if err != nil {
		return openedCandidate{}, err
	}
	var ns narrowedSettings
	switch {
	case c.p.scheme != nil:
		if err = sealedQuantizations(candReq, c.p); err != nil {
			return openedCandidate{}, err
		}
	case c.wantErr != nil:
		return openedCandidate{}, c.wantErr
	default:
		if routes, ns.podExcludedBy, err = ranked(routes, plaintextNarrowings(name, c, candReq, &ns)); err != nil {
			return openedCandidate{}, err
		}
	}
	keySeed, hasKeySeed := keyAffinityOf(c.o, name.model, c.aff)
	return openedCandidate{
		model:              name.model,
		requested:          rawModel,
		routes:             routes,
		settings:           ns.settings,
		droppedParameters:  ns.dropped,
		podSamplingDiffers: ns.podSamplingDiffers,
		podExcludedBy:      ns.podExcludedBy,
		ultra1214Differs:   ultra1214Differs,
		successor:          successor,
		keySeed:            keySeed,
		hasKeySeed:         hasKeySeed,
		ownCacheKey:        w.ownCacheKey(c.o, c.ask, name.model, c.aff),
		requestedAt:        idx,
		retiredJSONObject:  retiredJSONObject,
	}, nil
}

func grantedFrom(pool []chatRoute, ids []catalog.EndpointID) ([]chatRoute, bool) {
	if len(ids) == 0 {
		return nil, false
	}
	routes := make([]chatRoute, 0, len(ids))
	for i, id := range ids {
		at := slices.IndexFunc(pool, func(r chatRoute) bool { return r.endpoint == id })
		if at < 0 || slices.Contains(ids[:i], id) {
			return nil, false
		}
		routes = append(routes, pool[at])
	}
	return routes, true
}

func (o *openedChat) candidate(index int) (openedCandidate, bool) {
	if index < 0 || index >= len(o.candidates) {
		return openedCandidate{}, false
	}
	return o.candidates[index], true
}

func (o *openedChat) selectCandidate(cand openedCandidate) {
	o.routes = cand.routes
	o.first = cand.routes[0]
	o.call.Settings = cand.settings
	o.droppedParameters = cand.droppedParameters
	o.successor = cand.successor
	o.keySeed = cand.keySeed
	o.hasKeySeed = cand.hasKeySeed
	o.ownCacheKey = cand.ownCacheKey
	o.activeRequested = cand.requested
	o.activeRetiredJSON = cand.retiredJSONObject
	if cand.requestedAt > 0 && o.primaryModel != "" {
		o.fallbackFrom = string(o.primaryModel)
	} else {
		o.fallbackFrom = ""
	}
}

func (o *openedChat) candidateRequest() *chat.Request {
	req := o.call.WithModel(o.activeRequested)
	if o.activeRetiredJSON {
		req = req.With("response_format", anyJSONObject)
	}
	return req
}

func fitsSmallerHost(cands []openedCandidate, promptSize int) bool {
	for _, c := range cands {
		for _, r := range c.routes {
			if r.smallerHost && promptSize < r.ContextTokens {
				return true
			}
		}
	}
	return false
}
