package worker

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/billing/measure"
	"morse/backend/internal/billing/money"
	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
	"morse/backend/internal/frameconsent"
	"morse/backend/internal/health"
	"morse/backend/internal/keypool"
	"morse/backend/internal/media"
	"morse/backend/internal/promptcheck"
	"morse/backend/internal/strictjson"
	"morse/backend/internal/upstream"
	"morse/backend/internal/web"
)

type openedImages struct {
	cuts
	endpoint  catalog.EndpointID
	generator media.ImageGenerator
	screened  Screened
	req       *media.ImageRequest
	successor string
	inEnclave bool
}

func (w *InProcess) openImages(o Opening) (Admission, error) {
	req, err := media.ParseImageRequest(o.Body)
	if err != nil {
		return nil, contentRefusal(err)
	}
	var successor string
	req.Model, successor = answering(w, o, w.images, req.Model)
	generator, known := w.images[req.Model]
	if !known {
		return nil, apierr.ErrModelNotFound
	}
	if err := refuseProtocol(nil, protocolOf(o.Header.Get)); err != nil {
		return nil, err
	}
	if err := asRetiredImageNameWasServed(w.retired, generator.Spec(), req); err != nil {
		return nil, apierr.InvalidParameter(err.Error())
	}
	if err := generator.CheckImages(req); err != nil {
		return nil, apierr.InvalidParameter(err.Error())
	}
	oi := &openedImages{cuts: newCuts(), endpoint: w.endpoints[req.Model], generator: generator, screened: w.screened[req.Model], req: req, successor: successor, inEnclave: o.inEnclave()}
	return MediaAdmission{admitted: admitted{w.keep(o, oi)}, Route: req.Model, Units: req.N, References: len(req.References()), Resolution: req.Size.Resolution, Frames: req.ReferenceDigests(), PromptAsk: req.AsksPromptCheck()}, nil
}

func asRetiredImageNameWasServed(retired map[string]string, spec media.ImageSpec, req *media.ImageRequest) error {
	to, isRetired := retired[req.Model]
	if !isRetired {
		return nil
	}
	if !spec.Seed {
		req.Seed = nil
	}
	if refs := len(req.ReferenceImages()); spec.MaxReferences > 0 && refs > spec.MaxReferences {
		return strictjson.Invalid(fmt.Sprintf("%s was retired; %s, which replaced it, takes at most %d reference images.", req.Model, to, spec.MaxReferences))
	}
	return nil
}

func (o *openedImages) cut(reason measure.Cut) { o.cuts.cut(reason, false) }

func (o *openedImages) run(_ context.Context, w *InProcess, h Handle, g Grant, reply http.ResponseWriter) Measured {
	mg, ok := g.(MediaGrant)
	if !ok {
		return unrunnable(reply)
	}
	if mg.Units > 0 {
		o.req.N = min(o.req.N, mg.Units)
	}
	ctx, cancel := context.WithTimeout(o.cuts.run, media.ImageTimeout)
	defer cancel()
	ctx = keypool.WithAffinity(ctx, keypool.Affinity{UsePool: mg.UseKeyPool})
	ctx, usedKey := keypool.TrackKeyEnv(ctx)
	announceSuccessor(reply, o.successor)
	rw := newReplyWriter(reply)
	opened := time.Now()
	var imgs media.Images
	err := o.unconsented(mg)
	if err == nil {
		err = o.screen(ctx, w, mg)
	}
	var sealRef media.RefSealer
	if err == nil {
		sealRef, err = w.prepareRefSlots(mg.RefSlots, opened.Add(media.RefReadTTL))
	}
	if err == nil {
		o.req.RefSlots, o.req.SealRef = mg.RefSlots, sealRef
	}
	canceller, cancels := o.generator.(media.Canceller)
	switch {
	case err != nil:
	case cancels:
		imgs, err = canceller.GenerateImagesUntil(ctx, o.cuts.client.Done(), o.req)
	default:
		imgs, err = o.generator.GenerateImages(ctx, o.req)
	}
	returned := time.Now()
	if err == nil && mg.StoreBuild {
		// why: withheld pictures leave their cost behind with them. The person got nothing, so nothing is charged, and a
		// cost beside no picture would tell the relay what a sealed reply hides from it: that the check refused.
		if err = w.screenResults(ctx, imgs.List); err != nil {
			imgs = media.Images{}
		}
	}
	delivered := 0
	if err == nil {
		delivered = len(imgs.List)
	}
	m := Measured{Served: err == nil, Delivered: delivered, Cost: imgs.Cost, Endpoint: o.endpoint, ResultRefused: cmp.Or(imgs.Refused, health.WhyRefused(err)), PromptCheck: measuredDown(err)}
	end := endingOf(o.cuts.client, nil, nil)
	cutForCaller := end == cutByClient && cancels
	if end != cutByClient {
		var writeErr error
		if err == nil {
			writeErr = writeJSONBody(rw, func(w io.Writer) error { return media.WriteImages(w, time.Now(), imgs.List) })
		}
		end = endingOf(o.cuts.client, writeErr, err)
		// A client that leaves once the images began going out has them, so it pays as if it stayed.
		if end == cutByClient && rw.phase() == bodyBegun {
			end = completed
		}
	}
	m.Measurement.Outcome, m.Cut, m.Refusal = end.outcome(), end.cut(), end.refusal(err)
	m.Health = rw.observed(ctx, err, cutForCaller, opened, returned)
	if o.inEnclave {
		m.hideWhyNothingWasDrawn(imgs, err)
	}
	o.reportVendorRefusal(w, m.Health.Outcome, err, usedKey())
	w.reportLinkRefused(o.req.Model, err)
	if rw.unsent(err) {
		refuse(ctx, rw, err)
	}
	return m
}

// why: the relay bills from these facts, and a sealed or direct reply hides from it that a vendor blocked the prompt. A try
// that drew nothing would name the block by its cost, so it is not billed, and every 4xx reads the same.
func (m *Measured) hideWhyNothingWasDrawn(imgs media.Images, err error) {
	m.Cost = imgs.Cost.Less(imgs.Undrawn)
	if err != nil {
		m.Cost = money.Reported{}
	}
	if turnedDown(err) {
		m.Outcome, m.Cut, m.ResultRefused, m.Health.Outcome = measure.Rejected, measure.NotCut, "", health.ClientError
	}
}

func turnedDown(err error) bool {
	refusal, ok := errors.AsType[apierr.Error](err)
	return ok && refusal.Status/100 == 4
}

// why: an image vendor's 4xx is mostly its own judgment of a request Morse built, such as FLUX 3's refusals that reached
// apps as invalid_request, so a plain call logs its code too. The relay reads the log, so a sealed or direct call logs no 4xx
// and no block.
func (o *openedImages) reportVendorRefusal(w *InProcess, outcome health.Outcome, err error, keyEnv string) {
	if o.inEnclave && turnedDown(err) {
		return
	}
	if refused, isRefusal := errors.AsType[upstream.Refused](err); isRefusal && (vendorFaults[outcome] || outcome == health.ClientError) {
		w.reports.VendorRefused(VendorRefusal{Model: o.req.Model, Host: refused.Host, Status: refused.Status, Code: refused.PlainCode, Sentence: refused.Sentence, KeyEnv: keyEnv})
	}
	if empty, ok := errors.AsType[media.EmptyReply](err); ok && (!empty.NamesBlock || !o.inEnclave) {
		w.reports.VendorRefused(VendorRefusal{Model: o.req.Model, Host: empty.Host, Status: http.StatusOK, Code: upstream.PlainCode(empty.Reason), KeyEnv: keyEnv})
	}
}

func (o *openedImages) screen(ctx context.Context, w *InProcess, g MediaGrant) error {
	words := promptWords(o.req.Prompt(), o.req.NegativePrompt())
	switch {
	case g.StoreBuild:
		o.req.Filtered = true
		return w.screenStore(ctx, promptcheck.Image, words, o.req.References())
	case g.PromptCheck && (o.screened.Uncensored || o.req.AsksPromptCheck()):
		return w.screen(ctx, promptcheck.Image, promptcheck.Ask{Prompt: words, Rule: o.screened.rule()})
	}
	return nil
}

func (o *openedImages) unconsented(g MediaGrant) error {
	gated, ok := o.generator.(media.FrameConsentGated)
	if !ok || !gated.FramesNeedConsent() {
		return nil
	}
	if image, missing := frameconsent.Missing(o.req.ReferenceDigests(), g.ConsentedFrames); missing {
		return frameconsent.RequiredImage(image)
	}
	return nil
}

func writeJSONBody(w http.ResponseWriter, write func(io.Writer) error) error {
	return writeBody(w, "application/json", write)
}

func writeBody(w http.ResponseWriter, contentType string, write func(io.Writer) error) error {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	return write(w)
}

var ErrSealedOnly = apierr.Invalid(http.StatusForbidden, "sealed_required", "This model takes a request only through POST /v1/sealed.")

type openedCall struct {
	cuts
	endpoint    catalog.EndpointID
	call        func(ctx context.Context) (func(io.Writer) error, error)
	contentType string
	headers     []chat.Header
	refusal     error
}

func (w *InProcess) openSearch(o Opening) (Admission, error) {
	req, err := web.ParseSearchRequest(o.Body)
	if err != nil {
		return nil, contentRefusal(err)
	}
	var successor string
	req.Model, successor = answering(w, o, w.searches, req.Model)
	vendor, known := w.searches[req.Model]
	if !known {
		return nil, apierr.ErrModelNotFound
	}
	if err := refuseProtocol(nil, protocolOf(o.Header.Get)); err != nil {
		return nil, err
	}
	req.InCountry(o.Country)
	oc := &openedCall{cuts: newCuts(), endpoint: w.endpoints[req.Model], headers: successorHeaders(successor), call: func(ctx context.Context) (func(io.Writer) error, error) {
		results, err := vendor.Search(ctx, req)
		return func(w io.Writer) error { return web.WriteResults(w, results) }, err
	}}
	if w.sealedSearches[req.Model] && o.cek == nil {
		oc.refusal = ErrSealedOnly
	}
	return CallAdmission{admitted: admitted{w.keep(o, oc)}, Route: req.Model}, nil
}

func (w *InProcess) openFetch(o Opening) (Admission, error) {
	req, err := web.ParseFetchRequest(o.Body)
	if err != nil {
		return nil, contentRefusal(err)
	}
	var successor string
	req.Model, successor = answering(w, o, w.fetches, req.Model)
	vendor, known := w.fetches[req.Model]
	if !known {
		return nil, apierr.ErrModelNotFound
	}
	if err := refuseProtocol(nil, protocolOf(o.Header.Get)); err != nil {
		return nil, err
	}
	oc := &openedCall{cuts: newCuts(), endpoint: w.endpoints[req.Model], headers: successorHeaders(successor), call: func(ctx context.Context) (func(io.Writer) error, error) {
		page, err := vendor.Fetch(ctx, req)
		return func(w io.Writer) error { return web.WritePage(w, page) }, err
	}}
	return CallAdmission{admitted: admitted{w.keep(o, oc)}, Route: req.Model}, nil
}

func (o *openedCall) cut(reason measure.Cut) { o.cuts.cut(reason, false) }

func (o *openedCall) run(_ context.Context, w *InProcess, h Handle, g Grant, reply http.ResponseWriter) Measured {
	cg, ok := g.(CallGrant)
	if !ok {
		return unrunnable(reply)
	}
	ctx := keypool.WithAffinity(o.cuts.run, keypool.Affinity{UsePool: cg.UseKeyPool})
	rw := newReplyWriter(reply)
	opened := time.Now()
	var write func(io.Writer) error
	err := o.refusal
	if err == nil {
		write, err = o.call(ctx)
	}
	returned := time.Now()
	var writeErr error
	if err == nil {
		for _, h := range o.headers {
			rw.Header().Set(h.Name, h.Value)
		}
		writeErr = writeBody(rw, cmp.Or(o.contentType, "application/json"), write)
	}
	end := endingOf(o.cuts.client, writeErr, err)
	m := Measured{Measurement: measure.Measurement{Outcome: end.outcome()}, Cut: end.cut(), Served: err == nil, Refusal: end.refusal(err), Endpoint: o.endpoint}
	m.Health = rw.observed(ctx, err, false, opened, returned)
	if rw.unsent(err) {
		refuse(ctx, rw, err)
	}
	return m
}

func announceSuccessor(reply http.ResponseWriter, successor string) {
	if successor != "" {
		reply.Header().Set(HeaderModelSuccessor, successor)
	}
}

func (w *InProcess) reportLinkRefused(route string, err error) {
	if refused, ok := errors.AsType[health.LinkRefused](err); ok {
		w.reports.LinkRefused(route, refused.At)
	}
}
