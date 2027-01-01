package worker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/billing/measure"
	"morse/backend/internal/catalog"
	"morse/backend/internal/clip"
	"morse/backend/internal/frameconsent"
	"morse/backend/internal/health"
	"morse/backend/internal/jobs"
	"morse/backend/internal/keypool"
	"morse/backend/internal/media"
	"morse/backend/internal/promptcheck"
	"morse/backend/internal/research"
	"morse/backend/internal/upstream"
)

type openedVideo struct {
	cuts
	endpoint  catalog.EndpointID
	route     string
	generator media.VideoGenerator
	screened  Screened
	req       *media.VideoRequest
	successor string
	inEnclave bool
}

func (w *InProcess) openVideo(o Opening) (Admission, error) {
	req, err := media.ParseVideoRequest(o.Body)
	if err != nil {
		return nil, contentRefusal(err)
	}
	var successor string
	req.Model, successor = answering(w, o, w.videos, req.Model)
	generator, known := w.videos[req.Model]
	if !known {
		return nil, apierr.ErrModelNotFound
	}
	if !o.inEnclave() && w.sealsClipsOf(req.Model) {
		return nil, errClipsSealedOnly
	}
	if err := refuseProtocol(nil, protocolOf(o.Header.Get)); err != nil {
		return nil, err
	}
	resolved, err := generator.ResolveVideo(*req)
	if err != nil {
		return nil, contentRefusal(err)
	}
	ov := &openedVideo{cuts: newCuts(), endpoint: w.endpoints[req.Model], route: req.Model, generator: generator, screened: w.screened[req.Model], req: &resolved, successor: successor, inEnclave: o.inEnclave()}
	return MediaAdmission{admitted: admitted{w.keep(o, ov)}, Route: req.Model, Units: resolved.Seconds, References: len(resolved.ReferenceImages()), Resolution: resolved.Resolution, Frames: resolved.FrameDigests()}, nil
}

func (o *openedVideo) cut(reason measure.Cut) { o.cuts.cut(reason, false) }

func (o *openedVideo) submit(w *InProcess, g JobGrant, reply http.ResponseWriter, accepted func(media.Submitted)) Measured {
	queued := &VideoView{ID: g.ID, Object: "video", Model: o.req.Model, Status: media.Statuses.String(jobs.Queued), CreatedAt: g.CreatedAt.Unix()}
	announceSuccessor(reply, o.successor)
	tracked := o.cuts
	run, usedKey := keypool.TrackKeyEnv(tracked.run)
	tracked.run = run
	var failed error
	m := submit(tracked, o.endpoint, reply, queued, accepted, func(ctx context.Context) (media.Submitted, error) {
		sub, err := o.start(ctx, w, g, queued)
		failed = err
		return sub, err
	})
	o.reportVendorRefusal(w, m.Health.Outcome, failed, usedKey())
	return m
}

func (o *openedVideo) start(ctx context.Context, w *InProcess, g JobGrant, queued *VideoView) (media.Submitted, error) {
	if err := o.unconsented(g); err != nil {
		return media.Submitted{}, err
	}
	if err := o.screen(ctx, w, g); err != nil {
		return media.Submitted{}, err
	}
	sealRef, err := w.prepareRefSlots(g.RefSlots, g.Deadline)
	if err != nil {
		return media.Submitted{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, w.videoSubmit)
	defer cancel()
	upload := g.UploadURL
	var (
		pullTicket clip.Ticket
		pullKey    *clip.TicketKey
	)
	if w.sealsClipsOf(o.route) {
		var err error
		switch w.clipSealing[o.route] {
		case ClipVendorUpload:
			var key clip.Key
			upload, key, err = w.clips.uploadURL(g)
			if err == nil {
				queued.ClipKey = key.Encode()
			}
		case ClipEnclavePull:
			upload = ""
			pullTicket, pullKey, err = w.clips.ticketOf(g)
		case ClipUnsealed:
			panic("worker: sealsClipsOf returned true for ClipUnsealed")
		}
		if err != nil {
			return media.Submitted{}, err
		}
	}
	sub, err := o.generator.SubmitVideo(ctx, o.req, media.Submission{Deadline: g.Deadline, UploadURL: upload, Filtered: g.StoreBuild, RefSlots: g.RefSlots, SealRef: sealRef})
	if err != nil {
		return media.Submitted{}, err
	}
	if pullKey != nil {
		pullTicket.VendorID = sub.VendorID
		sub.SealTicket = pullTicket.Seal(pullKey)
		queued.ClipKey = pullTicket.Key.Encode()
	}
	return sub, nil
}

// why: the relay reads the worker's log, and a sealed or direct reply hides from it that a vendor turned the request down.
func (o *openedVideo) reportVendorRefusal(w *InProcess, outcome health.Outcome, err error, keyEnv string) {
	refused, isRefusal := errors.AsType[upstream.Refused](err)
	if !isRefusal || !vendorFaults[outcome] && (o.inEnclave || outcome != health.ClientError) {
		return
	}
	w.reports.VendorRefused(VendorRefusal{Model: o.route, Host: refused.Host, Status: refused.Status, Code: refused.PlainCode, Sentence: refused.Sentence, KeyEnv: keyEnv})
}

func (o *openedVideo) screen(ctx context.Context, w *InProcess, g JobGrant) error {
	switch {
	case g.StoreBuild:
		return w.screenStore(ctx, promptcheck.Video, o.req.Prompt(), o.uploads())
	case g.PromptCheck && o.screened.Uncensored:
		return w.screen(ctx, promptcheck.Video, promptcheck.Ask{Prompt: o.req.Prompt(), Rule: o.screened.rule()})
	}
	return nil
}

func (o *openedVideo) uploads() []string {
	uploads := o.req.ReferenceImages()
	for _, frame := range []string{o.req.FirstFrame(), o.req.LastFrame()} {
		if frame != "" {
			uploads = append(uploads, frame)
		}
	}
	return uploads
}

func (o *openedVideo) unconsented(g JobGrant) error {
	gated, ok := o.generator.(media.FrameConsentGated)
	if !ok || !gated.FramesNeedConsent() {
		return nil
	}
	if frame, missing := frameconsent.Missing(o.req.FrameDigests(), g.ConsentedFrames); missing {
		return frameconsent.Required(frame)
	}
	return nil
}

type openedResearch struct {
	cuts
	endpoint  catalog.EndpointID
	vendor    research.Researcher
	req       *research.Request
	successor string
}

func (w *InProcess) openResearch(o Opening) (Admission, error) {
	req, err := research.ParseRequest(o.Body)
	if err != nil {
		return nil, contentRefusal(err)
	}
	var successor string
	req.Model, successor = answering(w, o, w.researchers, req.Model)
	vendor, known := w.researchers[req.Model]
	if !known {
		return nil, apierr.ErrModelNotFound
	}
	if err := refuseProtocol(nil, protocolOf(o.Header.Get)); err != nil {
		return nil, err
	}
	or := &openedResearch{cuts: newCuts(), endpoint: w.endpoints[req.Model], vendor: vendor, req: req, successor: successor}
	return CallAdmission{admitted: admitted{w.keep(o, or)}, Route: req.Model}, nil
}

func (o *openedResearch) cut(reason measure.Cut) { o.cuts.cut(reason, false) }

func (o *openedResearch) submit(_ *InProcess, g JobGrant, reply http.ResponseWriter, accepted func(media.Submitted)) Measured {
	queued := ResearchView{ID: g.ID, Object: "research", Model: o.req.Model, Status: research.Statuses.String(jobs.Queued), CreatedAt: g.CreatedAt.Unix()}
	announceSuccessor(reply, o.successor)
	return submit(o.cuts, o.endpoint, reply, queued, accepted, func(ctx context.Context) (media.Submitted, error) {
		ctx, cancel := context.WithTimeout(ctx, researchCallTimeout)
		defer cancel()
		runID, err := o.vendor.Start(ctx, o.req)
		return media.Submitted{VendorID: runID}, err
	})
}

const (
	researchCallTimeout = 30 * time.Second
	// Parallel closes a run's event stream after 570 seconds; this bounds a stream that never closes.
	researchEventsWindow = 10 * time.Minute
)

type openedRead struct {
	cuts
	id      string
	clipKey string
}

func (w *InProcess) openRead(o Opening, pathValue func(string) string) (Admission, error) {
	id := pathValue("id")
	return ReadAdmission{admitted: admitted{w.keep(o, &openedRead{cuts: newCuts(), id: id, clipKey: o.clipKey})}, JobID: id}, nil
}

func (o *openedRead) cut(reason measure.Cut) { o.cuts.cut(reason, true) }

func (o *openedRead) run(_ context.Context, w *InProcess, _ Handle, g Grant, reply http.ResponseWriter) Measured {
	rw := newReplyWriter(reply)
	switch g := g.(type) {
	case VideoReadGrant:
		return w.streamVideo(o.cuts.run, rw, g, askedClip{o.id, o.clipKey})
	case ResearchReadGrant:
		return w.readResearch(o.cuts.run, rw, o.id, g)
	case ResearchEventsGrant:
		return w.relayEvents(o.cuts.run, rw, g)
	}
	return unrunnable(rw)
}

type askedClip struct{ id, key string }

type openClip struct {
	closer io.Closer
	body   io.Reader
	size   int64
}

func (w *InProcess) streamVideo(ctx context.Context, rw *replyWriter, g VideoReadGrant, clip askedClip) Measured {
	if g.StoreBuild {
		return w.sendCheckedClip(ctx, rw, g, clip)
	}
	return w.sendClip(ctx, rw, g, clip)
}

func (w *InProcess) sendClip(ctx context.Context, rw *replyWriter, g VideoReadGrant, clip askedClip) Measured {
	opened, failed := w.openClip(ctx, rw, g, clip)
	if failed != nil {
		return *failed
	}
	defer opened.closer.Close()
	return copyClip(rw, opened.body, opened.size)
}

func (w *InProcess) openClip(ctx context.Context, rw *replyWriter, g VideoReadGrant, clip askedClip) (openClip, *Measured) {
	sealing := w.clipSealing[g.Route]
	fromSealedStore := w.clips != nil && sealing == ClipEnclavePull && g.Output.URL != ""
	var (
		rc   io.ReadCloser
		size int64
		err  error
	)
	if fromSealedStore {
		rc, size, err = w.clips.openFromStore(ctx, g.Output.URL)
	} else {
		rc, size, err = w.videos[g.Route].OpenVideo(ctx, g.Output)
		w.reportLinkRefused(g.Route, err)
	}
	switch {
	case errors.Is(err, media.ErrVideoGone):
		apierr.WriteError(rw, ErrVideoExpired)
		return openClip{}, &Measured{Measurement: measure.Measurement{Outcome: measure.Rejected}, ResultRefused: health.WhyRefused(err)}
	case err != nil:
		refusal, _ := apierr.Refusal(err, apierr.ErrUpstream)
		apierr.WriteError(rw, refusal)
		return openClip{}, &Measured{Measurement: measure.Measurement{Outcome: measure.Failed}}
	}
	if !fromSealedStore && (w.clips == nil || sealing != ClipVendorUpload) {
		return openClip{rc, rc, size}, nil
	}
	body, size, err := w.clips.open(clip.id, clip.key, rc, size)
	if err != nil {
		rc.Close()
		refusal, _ := apierr.Refusal(err, errClipUnopened)
		apierr.WriteError(rw, refusal)
		return openClip{}, &Measured{Measurement: measure.Measurement{Outcome: measure.Failed}}
	}
	return openClip{rc, body, size}, nil
}

func copyClip(rw *replyWriter, body io.Reader, size int64) Measured {
	rw.Header().Set("Content-Type", "video/mp4")
	rw.Header().Set("Cache-Control", "no-store")
	if size > 0 {
		rw.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	}
	n, err := io.Copy(rw, body)
	return Measured{Served: true, Downloaded: err == nil && (size <= 0 || n == size)}
}

func (w *InProcess) readResearch(ctx context.Context, rw *replyWriter, id string, g ResearchReadGrant) Measured {
	view := ResearchView{ID: id, Object: "research", Model: g.Route, Status: research.Statuses.String(g.Status), CreatedAt: g.CreatedAt.Unix()}
	if g.Status == jobs.Failed {
		view.Error = &JobError{Code: g.Failure.String(), Message: researchFailures[g.Failure]}
	}
	if g.Status == jobs.Completed {
		read, cancel := context.WithTimeout(ctx, researchCallTimeout)
		defer cancel()
		output, err := w.researchers[g.Route].Output(read, g.VendorID)
		if err != nil {
			refusal, _ := apierr.Refusal(err, research.ErrUpstream)
			apierr.WriteError(rw, refusal)
			return Measured{Measurement: measure.Measurement{Outcome: measure.Failed}}
		}
		view.Output = &output
	}
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(http.StatusOK)
	err := json.NewEncoder(rw).Encode(view)
	return Measured{Served: true, Downloaded: view.Output != nil && err == nil}
}

func (w *InProcess) relayEvents(ctx context.Context, rw *replyWriter, g ResearchEventsGrant) Measured {
	relay := &eventStream{w: rw, rc: http.NewResponseController(rw)}
	if !g.Status.Active() {
		relay.researchEvent(research.State(g.Status))
		return Measured{Served: true}
	}
	ctx, cancel := context.WithTimeout(ctx, researchEventsWindow)
	defer cancel()
	stream, err := w.researchers[g.Route].Watch(ctx, g.VendorID)
	if err != nil {
		refusal, _ := apierr.Refusal(err, research.ErrUpstream)
		apierr.WriteError(rw, refusal)
		return Measured{Measurement: measure.Measurement{Outcome: measure.Failed}}
	}
	defer stream.Close()
	relayResearch(ctx, relay, stream, w.keepaliveEvery)
	return Measured{Served: true}
}

func relayResearch(ctx context.Context, relay *eventStream, stream research.Stream, keepalive time.Duration) {
	events := make(chan research.Event)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		stream.Each(func(e research.Event) error {
			select {
			case events <- e:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	relay.start()
	if relay.flush() != nil {
		return
	}
	defer relay.keepAlive(ctx, keepalive)()
	for {
		var err error
		select {
		case e := <-events:
			err = relay.researchEvent(e)
		case <-ended:
			return
		case <-ctx.Done():
			return
		}
		if err != nil {
			return
		}
	}
}

func (s *eventStream) researchEvent(e research.Event) error {
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return s.write(func(w io.Writer) error { return writeEvent(w, "", data) })
}

func submit(c cuts, endpoint catalog.EndpointID, reply http.ResponseWriter, queued any, accepted func(media.Submitted), start func(ctx context.Context) (media.Submitted, error)) Measured {
	ctx := c.run
	rw := newReplyWriter(reply)
	opened := time.Now()
	sub, err := start(ctx)
	returned := time.Now()
	var writeErr error
	if err == nil {
		accepted(sub)
		writeErr = writeJSONBody(rw, func(w io.Writer) error { return json.NewEncoder(w).Encode(queued) })
	}
	end := endingOf(c.client, writeErr, err)
	m := Measured{Measurement: measure.Measurement{Outcome: end.outcome()}, Cut: end.cut(), Served: err == nil, Refusal: end.refusal(err), Endpoint: endpoint, ResultRefused: health.WhyRefused(err), PromptCheck: measuredDown(err)}
	m.Health = rw.observed(ctx, err, false, opened, returned)
	if rw.unsent(err) {
		refuse(ctx, rw, err)
	}
	return m
}
