package worker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/chat"
	"morse/backend/internal/dialect"
	"morse/backend/internal/e2ee"
	"morse/backend/internal/health"
	"morse/backend/internal/strictjson"
	"morse/backend/internal/web"
)

var (
	errNoSuchRoute        = apierr.Invalid(http.StatusNotFound, "not_found", "The worker serves no such route.")
	errDuplicateKey       = apierr.Invalid(http.StatusBadRequest, "duplicate_json_key", "A JSON object in the request body repeats a key, or spells one key in two cases. Send each key once.")
	errTooManyMessages    = apierr.Invalid(http.StatusBadRequest, "too_many_messages", "messages may hold at most "+strconv.Itoa(chat.MaxMessages)+" entries.")
	errTooManyValues      = apierr.Invalid(http.StatusBadRequest, "request_too_complex", "The request body may hold at most "+strconv.Itoa(chat.MaxJSONValues)+" JSON values.")
	errInvalidURL         = apierr.Invalid(http.StatusBadRequest, "invalid_url", "url must be an http or https URL of at most "+strconv.Itoa(web.MaxURLLength)+" characters, without credentials, on a public host and the default port, 80, or 443.")
	errInvalidOutputLimit = apierr.Invalid(http.StatusBadRequest, "invalid_output_limit", "max_tokens and max_completion_tokens must be positive integers when set.")
)

var ErrVideoExpired = apierr.Invalid(http.StatusGone, "video_expired", "The video was deleted: videos are kept for an hour after they finish at most, and go sooner once the app that made one has saved it, or an API key has downloaded it whole.")

func refuse(ctx context.Context, w http.ResponseWriter, err error) {
	refusal, wait, send := mappedRefusal(ctx, err)
	if !send {
		return
	}
	if wait > 0 {
		apierr.SetRetryAfter(w, wait)
	}
	apierr.WriteError(w, refusal)
}

func refuseAfterKeepalive(ctx context.Context, rw *replyWriter, encoder dialect.Encoder, err error) {
	refusal, _, send := mappedRefusal(ctx, err)
	if !send {
		return
	}
	es := &eventStream{w: rw, rc: http.NewResponseController(rw)}
	_ = es.events(encoder.Failed(refusal))
}

func mappedRefusal(ctx context.Context, err error) (apierr.Error, time.Duration, bool) {
	end, cut := cutOf(ctx, nil)
	cutByShutdown := cut && end == cutByProxy
	clientHungUpOrTimedOut := cut && !cutByShutdown
	var refusal apierr.Error
	switch {
	case cutByShutdown:
		return apierr.ErrShuttingDown, 0, true
	case errors.As(err, &refusal):
		var wait time.Duration
		if waits, ok := errors.AsType[interface {
			error
			Wait() time.Duration
		}](err); ok {
			wait = waits.Wait()
		}
		return refusal, wait, true
	case errors.Is(err, e2ee.ErrNotApplied), errors.Is(err, chat.ErrUnsealedReply):
		return ErrE2EENotApplied, 0, true
	case clientHungUpOrTimedOut:
		return apierr.Error{}, 0, false
	default:
		return apierr.ErrUpstream, 0, true
	}
}

func streamed(contentType string) bool {
	return strings.HasPrefix(strings.ToLower(contentType), eventStreamType)
}

func evidenceOf(ctx context.Context, err, writeErr error, began bool) health.Evidence {
	evidence := health.Evidence{Err: faultOf(err), Began: began}
	if end, cut := cutOf(ctx, writeErr); cut {
		evidence.Cut = end.healthCut()
	}
	return evidence
}

func faultOf(err error) error {
	if brokeSeal(err) {
		return fmt.Errorf("%w: %w", apierr.ErrUnattested, err)
	}
	return err
}

func brokeSeal(err error) bool {
	return errors.Is(err, chat.ErrSealBroken) || errors.Is(err, e2ee.ErrNotApplied)
}

var contentRefusals = apierr.Table{
	strictjson.ErrDuplicateKey: errDuplicateKey,
	chat.ErrTooManyMessages:    errTooManyMessages,
	chat.ErrTooManyValues:      errTooManyValues,
	chat.ErrInvalidOutputLimit: errInvalidOutputLimit,
	apierr.ErrRemoteMedia:      apierr.ErrRemoteMedia,
	web.ErrInvalidURL:          errInvalidURL,
}

func contentRefusal(err error) error {
	if refusal, ok := contentRefusals.Find(err); ok {
		return refusal
	}
	if invalid := strictjson.Invalid(""); errors.As(err, &invalid) {
		return apierr.InvalidParameter(string(invalid))
	}
	return err
}
