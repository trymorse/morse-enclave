package worker

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"morse/backend/internal/apierr"
	"morse/backend/internal/billing/measure"
	"morse/backend/internal/clipframes"
	"morse/backend/internal/media"
	"morse/backend/internal/promptcheck"
)

const (
	picturesAtOnce       = 6
	pictureCheckTimeout  = 20 * time.Second
	pictureCheckAttempts = 3
	pictureCheckPause    = time.Second
	// why: the phone app's request ends after a minute with no byte, and a clip sends none until its check passes.
	clipCheckTimeout = 50 * time.Second
	// why: a clip is held in memory whole while it is checked, and the phone app's own replies stop at this size.
	maxCheckedClip = 64 << 20
	// why: net/http ends a reply only when its client hangs up, so without this a few slow readers would keep every
	// held clip's place and no one else could open one.
	clipSendTimeout = 3 * time.Minute
)

// why: the enclave has 2.5 GB for every chat and picture it relays, and a checked clip is held whole until it is sent, so
// only a few are held at once and the rest wait inside their own time limit.
const clipsHeld = 4

var (
	errPictureRefused = errors.New("worker: a picture was refused")
	errClipCheckSlow  = errors.New("worker: the clip was not checked in time")
	errClipTooLarge   = errors.New("worker: the clip is too large to check")
	errClipUnchecked  = apierr.Error{Status: http.StatusServiceUnavailable, Type: "server_error", Code: apierr.ErrPromptCheckDown.Code, Message: "Morse can't check this video right now, so it isn't shown. Try again in a few minutes."}
)

// why: apps installed from a phone store may show no nudity or sexual content, so their words and uploads are read
// before any vendor sees them, on every model. Refusals and outages from either check end the request the same way,
// and a refusal wins over an outage so a person is told to change what they sent rather than to try it again.
func (w *InProcess) screenStore(ctx context.Context, kind promptcheck.Kind, words string, uploads []string) error {
	if w.promptCheck == nil || w.promptCheck.Pictures == nil {
		return checkDown(promptcheck.ErrNotConfigured)
	}
	var wordsErr, uploadsErr error
	var both sync.WaitGroup
	both.Go(func() {
		if words != "" {
			wordsErr = w.screen(ctx, kind, promptcheck.Ask{Prompt: words, Rule: promptcheck.AnySexual})
		}
	})
	both.Go(func() { uploadsErr = w.screenPictures(ctx, kind, uploads) })
	both.Wait()
	switch {
	case errors.Is(wordsErr, apierr.ErrPromptRefused):
		return wordsErr
	case errors.Is(uploadsErr, apierr.ErrPictureRefused):
		return uploadsErr
	}
	return gravest(wordsErr, uploadsErr)
}

// why: some image models draw what a negative prompt names, and one naming clothes asks for nudity as plainly as the
// prompt could.
func promptWords(prompt, negative string) string {
	if negative == "" {
		return prompt
	}
	return prompt + "\n\nDo not show: " + negative
}

func (w *InProcess) screenResults(ctx context.Context, images []media.Image) error {
	pictures := make([]string, len(images))
	for i, img := range images {
		pictures[i] = img.DataURL()
	}
	return w.screenPictures(ctx, promptcheck.Image, pictures)
}

func (w *InProcess) screenPictures(ctx context.Context, kind promptcheck.Kind, pictures []string) error {
	if len(pictures) == 0 {
		return nil
	}
	c := w.promptCheck
	if c == nil || c.Pictures == nil {
		return checkDown(promptcheck.ErrNotConfigured)
	}
	group, running := errgroup.WithContext(ctx)
	group.SetLimit(picturesAtOnce)
	unjudged := make([]error, len(pictures))
	for i, picture := range pictures {
		group.Go(func() error {
			refused, err := c.refusesPicture(running, picture)
			unjudged[i] = err
			if refused {
				return errPictureRefused
			}
			return nil
		})
	}
	if group.Wait() != nil {
		return w.verdict(ctx, kind, true, nil, apierr.ErrPictureRefused)
	}
	return w.verdict(ctx, kind, false, gravest(unjudged...), apierr.ErrPictureRefused)
}

func (c *PromptCheck) refusesPicture(ctx context.Context, picture string) (bool, error) {
	var err error
	for attempt := range pictureCheckAttempts {
		if ctx.Err() != nil {
			return false, cmp.Or(err, ctx.Err())
		}
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return false, err
			case <-time.After(cmp.Or(c.Pause, pictureCheckPause)):
			}
		}
		var refused bool
		if refused, err = c.oncePicture(ctx, picture); err == nil {
			return refused, nil
		}
	}
	return false, err
}

func (c *PromptCheck) oncePicture(ctx context.Context, picture string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, pictureCheckTimeout)
	defer cancel()
	score, err := c.Pictures.ScorePicture(ctx, picture)
	if err != nil {
		return false, err
	}
	return promptcheck.RefusesPicture(score)
}

// why: a place is given up only once the clip is sent, since its bytes stay in memory until then.
func (w *InProcess) sendCheckedClip(ctx context.Context, rw *replyWriter, g VideoReadGrant, clip askedClip) Measured {
	checking, cancel := context.WithTimeoutCause(ctx, clipCheckTimeout, errClipCheckSlow)
	defer cancel()
	switch w.vendorVerdict(checking, g) {
	case media.Flagged:
		apierr.WriteError(rw, apierr.ErrPictureRefused)
		return Measured{Measurement: measure.Measurement{Outcome: measure.Rejected}}
	case media.Cleared:
		return w.sendClip(ctx, rw, g, clip)
	case media.Unjudged:
	}
	if w.promptCheck == nil {
		return clipUnchecked(rw, checkDown(promptcheck.ErrNotConfigured))
	}
	id := checkedClipID{route: g.Route, id: clip.id}
	turn, err := w.clipPlaces.turn(checking, g.Holder, id, w.now)
	if err != nil {
		return clipUnchecked(rw, w.verdict(checking, promptcheck.Video, false, promptcheck.ErrClipUnready, apierr.ErrPictureRefused))
	}
	switch turn {
	case clipTurnPassed:
		return w.sendClip(ctx, rw, g, clip)
	case clipTurnPlace:
	}
	defer w.clipPlaces.release(g.Holder)
	return w.checkAndSendClip(ctx, checking, rw, g, clip)
}

func (w *InProcess) checkAndSendClip(ctx, checking context.Context, rw *replyWriter, g VideoReadGrant, clip askedClip) Measured {
	opened, failed := w.openClip(checking, rw, g, clip)
	if failed != nil {
		if checking.Err() != nil {
			_ = w.verdict(checking, promptcheck.Video, false, checking.Err(), apierr.ErrPictureRefused)
		}
		return *failed
	}
	defer opened.closer.Close()
	whole, err := w.checkedClip(checking, opened.body)
	if err != nil {
		return clipUnchecked(rw, err)
	}
	w.clipPlaces.pass(checkedClipID{route: g.Route, id: clip.id}, w.now())
	replies := http.NewResponseController(rw.outer)
	_ = replies.SetWriteDeadline(time.Now().Add(clipSendTimeout))
	defer func() { _ = replies.SetWriteDeadline(time.Time{}) }()
	return sendRead(rw, w.readToMark(ctx, g.Route, bytes.NewReader(whole)), bytes.NewReader(whole), int64(len(whole)))
}

func (w *InProcess) checkedClip(ctx context.Context, body io.Reader) ([]byte, error) {
	clip, err := readClip(body)
	var stills []string
	if err == nil {
		stills, err = clipframes.Stills(ctx, clip)
	}
	if err != nil {
		return nil, w.verdict(ctx, promptcheck.Video, false, promptcheck.ErrClipUnready, apierr.ErrPictureRefused)
	}
	return clip, w.screenPictures(ctx, promptcheck.Video, stills)
}

func clipUnchecked(rw *replyWriter, err error) Measured {
	switch {
	case errors.Is(err, apierr.ErrPictureRefused):
		apierr.WriteError(rw, apierr.ErrPictureRefused)
		return Measured{Measurement: measure.Measurement{Outcome: measure.Rejected}}
	case errors.Is(err, apierr.ErrPromptCheckDown):
		apierr.WriteError(rw, errClipUnchecked)
		return Measured{Measurement: measure.Measurement{Outcome: measure.Failed}, PromptCheck: measuredDown(err)}
	}
	apierr.WriteError(rw, errClipUnchecked)
	return Measured{Measurement: measure.Measurement{Outcome: measure.Cancelled}}
}

func (w *InProcess) vendorVerdict(ctx context.Context, g VideoReadGrant) media.Verdict {
	judge, judges := w.videos[g.Route].(media.VideoJudge)
	if !judges {
		return media.Unjudged
	}
	return judge.JudgedVideo(ctx, g.Output.VendorID)
}

func readClip(body io.Reader) ([]byte, error) {
	clip, err := io.ReadAll(io.LimitReader(body, maxCheckedClip+1))
	switch {
	case err != nil:
		return nil, err
	case len(clip) > maxCheckedClip:
		return nil, errClipTooLarge
	}
	return clip, nil
}
