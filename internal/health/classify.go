package health

import (
	"context"
	"errors"

	"morse/backend/internal/apierr"
	"morse/backend/internal/upstream"
)

type Cut uint8

const (
	NotCut Cut = iota
	CutByCaller
	CutByDeadline
	CutByShutdown
)

var cutOutcomes = [...]Outcome{CutByCaller: ClientCancel, CutByDeadline: Deadline, CutByShutdown: Shutdown}

type Evidence struct {
	Err   error
	Cut   Cut
	Began bool
}

var byCode = map[string]Outcome{
	apierr.ErrUpstreamBusy.Code:          UpstreamBusy,
	apierr.ErrUpstreamUnavailable.Code:   UpstreamUnavailable,
	apierr.ErrUpstreamRefused.Code:       UpstreamRefused,
	apierr.ErrUpstream.Code:              UpstreamError,
	apierr.ErrUpstreamRetention.Code:     Retention,
	apierr.ErrUnattested.Code:            Unattested,
	apierr.ErrContextLengthExceeded.Code: ContextOverflow,
	apierr.ErrContentFilter.Code:         ContentFilter,
	apierr.ErrNoImage.Code:               ClientError,
	apierr.ErrInvalidRequest.Code:        ClientError,
	apierr.ErrRemoteMedia.Code:           ClientError,
	apierr.ErrRequestTooLarge.Code:       ClientError,
	apierr.ErrModelNotFound.Code:         ClientError,
	apierr.ErrModelPaused.Code:           ClientError,
	apierr.ErrInvalidBody.Code:           ClientError,
	apierr.ErrUnavailable.Code:           Shutdown,
	apierr.ErrUnavailableHere.Code:       ClientError,
	// why: Morse's own per-account limit refused the caller before any vendor saw the request.
	apierr.ErrRateLimited.Code: ClientError,
	// why: the check stopped the request before its vendor saw it, so its outage is not the vendor's.
	apierr.ErrPromptCheckDown.Code: ClientError,
}

var breaksMidstream = map[Outcome]bool{UpstreamBusy: true, UpstreamError: true, UpstreamUnavailable: true, UpstreamQuota: true, EndpointGone: true}

var failsOver = map[Outcome]bool{UpstreamBusy: true, UpstreamError: true, Unreachable: true, Stalled: true, UpstreamUnavailable: true, UpstreamQuota: true, EndpointGone: true, Unattested: true, ContextOverflow: true}

// tripsBreaker holds MidstreamBreak although it never fails over: the reply that broke stays with its client, but a host
// that breaks every stream after its first chunk is as broken as one that fails before it, and only an open circuit
// keeps the next turns, its home's among them, off it.
// It holds Malformed for the same reason: the client kept the reply, and a host that sends unusable calls is broken.
var tripsBreaker = map[Outcome]bool{UpstreamBusy: true, UpstreamError: true, Unreachable: true, Stalled: true, UpstreamUnavailable: true, UpstreamQuota: true, EndpointGone: true, MidstreamBreak: true, Unattested: true, Malformed: true}

func (o Outcome) FailsOver() bool { return failsOver[o] }

func (o Outcome) TripsBreaker() bool { return tripsBreaker[o] }

// why: a refusal may name the outcome it is recorded under and the outcome the lone endpoint's retry treats it as, so
// what telemetry counts can differ from how a chat is retried.
type Hinted interface {
	HealthOutcome() Outcome
	RetriesAs() Outcome
}

func RetryOutcome(err error, recorded Outcome) Outcome {
	var hinted Hinted
	if errors.As(err, &hinted) {
		return hinted.RetriesAs()
	}
	return recorded
}

func Classify(e Evidence) Outcome {
	var refusal apierr.Error
	var hinted Hinted
	cut := e.Cut != NotCut
	switch {
	case e.Err == nil && !cut:
		return OK
	case e.Err == nil:
		return cutOutcomes[e.Cut]
	case errors.Is(e.Err, upstream.ErrEgressRefused), errors.Is(e.Err, upstream.ErrDispatchLimit), errors.Is(e.Err, upstream.ErrSecondAttempt),
		errors.Is(e.Err, upstream.ErrRaceLost):
		// why: the Privacy Veil, a validation dispatch limit, a one-attempt scope or a lost race refused the request
		// before it left, so the vendor was not reached and the outcome says nothing about it.
		return ClientError
	case errors.Is(e.Err, upstream.ErrUnreachable):
		return Unreachable
	case errors.Is(e.Err, upstream.ErrStalled):
		return Stalled
	case errors.Is(e.Err, context.DeadlineExceeded):
		return Deadline
	case cut && errors.Is(e.Err, context.Canceled):
		return cutOutcomes[e.Cut]
	case errors.As(e.Err, &hinted):
		return hinted.HealthOutcome()
	case errors.As(e.Err, &refusal):
		outcome := ofRefusal(refusal)
		if e.Began && breaksMidstream[outcome] {
			return MidstreamBreak
		}
		return outcome
	case cut:
		return cutOutcomes[e.Cut]
	case e.Began:
		return MidstreamBreak
	}
	return UpstreamError
}

func ofRefusal(refusal apierr.Error) Outcome {
	if outcome, listed := byCode[refusal.Code]; listed {
		return outcome
	}
	if refusal.Status/100 == 4 {
		return ClientError
	}
	return UpstreamError
}
