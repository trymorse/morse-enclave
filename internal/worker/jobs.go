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
	"morse/backend/internal/media"
	"morse/backend/internal/promptcheck"
	"morse/backend/internal/research"
)

type openedVideo struct {
	cuts
	endpoint  catalog.EndpointID
	route     string
	generator media.VideoGenerator
	screened  Screened
	req       *media.VideoRequest
	successor string
}

func (w *InProcess) openVideo(o Opening) (Admission, error) {
	req, err := media.ParseVideoRequest(o.Body)
	if err != nil {
		return nil, contentRefusal(err)
	}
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
	ov := &openedVideo{cuts: newCuts(), endpoint: w.endpoints[req.Model], route: req.Model, generator: generator, screened: w.screened[req.Model], req: &resolved, successor: w.retired[req.Model]}
	return MediaAdmission{admitted: admitted{w.keep(o, ov)}, Route: req.Model, Units: resolved.Seconds, References: len(resolved.ReferenceImages()), Resolution: resolved.Resolution, Frames: resolved.FrameDigests()}, nil
}

func (o *openedVideo) cut(reason measure.Cut) { o.cuts.cut(reason, false) }

func (o *openedVideo) submit(w *InProcess, g JobGrant, reply http.ResponseWriter, accepted func(media.Submitted)) Measured {
	queued := &VideoView{ID: g.ID, Object: "video", Model: o.req.Model, Status: media.Statuses.String(jobs.Queued), CreatedAt: g.CreatedAt.Unix()}
	announceSuccessor(reply, o.successor)
	return submit(o.cuts, o.endpoint, reply, queued, accepted, func(ctx context.Context) (media.Submitted, error) {
		if err := o.unconsented(g); err != nil {
			return media.Submitted{}, err
		}
		if err := w.screen(ctx, g.PromptCheck && o.screened.Uncensored, o.screened, promptcheck.Video, o.req.Prompt()); err != nil {
			return media.Submitted{}, err
		}
		ctx, cancel := context.WithTimeout(ctx, w.videoSubmit)
		defer cancel()
		upload := g.UploadURL
		if w.sealsClipsOf(o.route) {
			var key clip.Key
			var err error
			if upload, key, err = w.clips.uploadURL(g); err != nil {
				return media.Submitted{}, err
			}
			queued.ClipKey = key.Encode()
		}
		return o.generator.SubmitVideo(ctx, o.req, media.Submission{Deadline: g.Deadline, UploadURL: upload})
	})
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
	endpoint catalog.EndpointID
	vendor   research.Researcher
	req      *research.Request
}

func (w *InProcess) openResearch(o Opening) (Admission, error) {
	req, err := research.ParseRequest(o.Body)
	if err != nil {
		return nil, contentRefusal(err)
	}
	vendor, known := w.researchers[req.Model]
	if !known {
		return nil, apierr.ErrModelNotFound
	}
	if err := refuseProtocol(nil, protocolOf(o.Header.Get)); err != nil {
		return nil, err
	}
	or := &openedResearch{cuts: newCuts(), endpoint: w.endpoints[req.Model], vendor: vendor, req: req}
	return CallAdmission{admitted: admitted{w.keep(o, or)}, Route: req.Model}, nil
}

func (o *openedResearch) cut(reason measure.Cut) { o.cuts.cut(reason, false) }

func (o *openedResearch) submit(_ *InProcess, g JobGrant, reply http.ResponseWriter, accepted func(media.Submitted)) Measured {
	queued := ResearchView{ID: g.ID, Object: "research", Model: o.req.Model, Status: research.Statuses.String(jobs.Queued), CreatedAt: g.CreatedAt.Unix()}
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
		return w.streamVideo(o.cuts.run, rw, g, o.id, o.clipKey)
	case ResearchReadGrant:
		return w.readResearch(o.cuts.run, rw, o.id, g)
	case ResearchEventsGrant:
		return w.relayEvents(o.cuts.run, rw, g)
	}
	return unrunnable(rw)
}

func (w *InProcess) streamVideo(ctx context.Context, rw *replyWriter, g VideoReadGrant, id, clipKey string) Measured {
	rc, size, err := w.videos[g.Route].OpenVideo(ctx, g.Output)
	w.reportLinkRefused(g.Route, err)
	switch {
	case errors.Is(err, media.ErrVideoGone):
		apierr.WriteError(rw, ErrVideoExpired)
		return Measured{Measurement: measure.Measurement{Outcome: measure.Rejected}, ResultRefused: health.WhyRefused(err)}
	case err != nil:
		apierr.WriteError(rw, apierr.ErrUpstream)
		return Measured{Measurement: measure.Measurement{Outcome: measure.Failed}}
	}
	defer rc.Close()
	var body io.Reader = rc
	if w.sealsClipsOf(g.Route) {
		if body, size, err = w.clips.open(id, clipKey, rc, size); err != nil {
			refusal, _ := apierr.Refusal(err, errClipUnopened)
			apierr.WriteError(rw, refusal)
			return Measured{Measurement: measure.Measurement{Outcome: measure.Failed}}
		}
	}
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
	m := Measured{Measurement: measure.Measurement{Outcome: end.outcome()}, Cut: end.cut(), Served: err == nil, Refusal: end.refusal(err), Endpoint: endpoint, ResultRefused: health.WhyRefused(err)}
	m.Health = rw.observed(ctx, err, false, opened, returned)
	if rw.unsent(err) {
		refuse(ctx, rw, err)
	}
	return m
}
