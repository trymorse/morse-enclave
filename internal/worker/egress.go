package worker

import (
	"cmp"
	"errors"
	"net/http"
	"slices"
	"strings"

	"morse/backend/internal/apierr"
	"morse/backend/internal/billing/measure"
	"morse/backend/internal/billing/money"
	"morse/backend/internal/chat"
	"morse/backend/internal/health"
	"morse/backend/internal/jobs"
	"morse/backend/internal/media"
	"morse/backend/internal/upstream"
)

type relayEgress uint8

const (
	egressPlain relayEgress = iota
	egressSealed
)

func (o Opening) egress() relayEgress {
	if o.inEnclave() {
		return egressSealed
	}
	return egressPlain
}

func (o *openedChat) egress() relayEgress {
	if o.reqTransport == transportPlain {
		return egressPlain
	}
	return egressSealed
}

type refusalEvent struct {
	model   string
	outcome health.Outcome
	err     error
	keyEnv  string
}

func (e relayEgress) projectPictureMeasured(m Measured, imgs media.Images, err error) Measured {
	switch e {
	case egressPlain:
		return m
	case egressSealed:
		return projectSealedPictureMeasured(m, imgs, err)
	}
	panic("worker: unknown relayEgress")
}

func projectSealedPictureMeasured(m Measured, imgs media.Images, err error) Measured {
	if turnedDown(err) {
		return Measured{
			Measurement: measure.Measurement{Outcome: measure.Rejected},
			Cut:         measure.NotCut,
			Endpoint:    m.Endpoint,
			Health: health.Observation{
				Outcome:      health.ClientError,
				Duration:     m.Health.Duration,
				UpstreamWait: m.Health.UpstreamWait,
				CallerWait:   m.Health.CallerWait,
			},
			PromptCheck: m.PromptCheck,
		}
	}
	cost := money.Reported{}
	if err == nil {
		cost = imgs.Cost.Less(imgs.Undrawn)
	}
	return Measured{
		Measurement:   m.Measurement,
		Cut:           m.Cut,
		Served:        m.Served,
		Delivered:     m.Delivered,
		Cost:          cost,
		Endpoint:      m.Endpoint,
		ResultRefused: allowedSealedResultRefused(m.ResultRefused),
		Health:        sealedObservation(m.Health),
		PromptCheck:   m.PromptCheck,
	}
}

func (e relayEgress) finishMeasured(m *Measured, status int, code string) {
	switch e {
	case egressPlain:
		return
	case egressSealed:
		*m = buildSealedMeasured(*m, status, code)
		return
	}
	panic("worker: unknown relayEgress")
}

func buildSealedMeasured(m Measured, status int, code string) Measured {
	var sealedStatus int
	var sealedCode string
	if status >= http.StatusInternalServerError {
		sealedStatus, sealedCode = status, cmp.Or(code, sealedCodeOther)
	}
	return Measured{
		Measurement:       m.Measurement,
		Cut:               m.Cut,
		Served:            m.Served,
		Delivered:         m.Delivered,
		Downloaded:        m.Downloaded,
		Cost:              m.Cost,
		SealedStatusClass: status / 100,
		SealedStatus:      sealedStatus,
		SealedCode:        sealedCode,
		Health:            sealedObservation(m.Health),
		ResultRefused:     allowedSealedResultRefused(m.ResultRefused),
		Follow:            m.Follow,
		Unsampled:         m.Unsampled,
		Endpoint:          m.Endpoint,
		Unserved:          m.Unserved,
		Deferred:          m.Deferred,
		DeferredRefusal:   m.DeferredRefusal,
		Answered:          m.Answered,
		FailedOver:        sealedTries(m.FailedOver),
		VendorWait:        m.VendorWait,
		PrivacyVeil:       m.PrivacyVeil,
		PromptCheck:       m.PromptCheck,
		Late:              sealedLate(m.Late),
		Lingers:           m.Lingers,
		Counted:           m.Counted,
		Timing:            m.Timing,
		MorseReceipt:      m.MorseReceipt,
		EffortAsked:       m.EffortAsked,
		EffortForwarded:   m.EffortForwarded,
	}
}

func sealedTries(tries []Try) []Try {
	if len(tries) == 0 {
		return nil
	}
	out := make([]Try, len(tries))
	for i, t := range tries {
		out[i] = Try{Endpoint: t.Endpoint, Health: sealedObservation(t.Health)}
	}
	return out
}

func sealedLate(in <-chan Try) <-chan Try {
	if in == nil {
		return nil
	}
	out := make(chan Try, cap(in))
	go func() {
		defer close(out)
		for t := range in {
			out <- Try{Endpoint: t.Endpoint, Health: sealedObservation(t.Health)}
		}
	}()
	return out
}

func sealedObservation(h health.Observation) health.Observation {
	outcome := h.Outcome
	switch {
	case outcome == health.ContentFilter:
		outcome = health.ClientError
	case (outcome == health.UpstreamError || (outcome == health.UpstreamBusy && !h.HandedBack)) && h.RequestRefused:
		outcome = health.ClientError
	}
	return health.Observation{
		Path:          h.Path,
		Outcome:       outcome,
		Duration:      h.Duration,
		TTFT:          h.TTFT,
		Overhead:      h.Overhead,
		OutputTokens:  h.OutputTokens,
		Retries:       h.Retries,
		Hedges:        h.Hedges,
		Malformed:     h.Malformed,
		QuotaRefused:  h.QuotaRefused,
		EndpointGone:  h.EndpointGone,
		HandedBack:    h.HandedBack,
		PodPressure:   h.PodPressure,
		SlotRefused:   h.SlotRefused,
		SchemaBusy:    h.SchemaBusy,
		Window:        h.Window,
		FailedOver:    h.FailedOver,
		VendorWait:    h.VendorWait,
		FirstAnswer:   h.FirstAnswer,
		Thinking:      h.Thinking,
		WorkerOpen:    h.WorkerOpen,
		LedgerOpen:    h.LedgerOpen,
		OpenRoundTrip: h.OpenRoundTrip,
		Dispatch:      h.Dispatch,
		WorkerReopen:  h.WorkerReopen,
		Standing:      h.Standing,
		Checks:        h.Checks,
		Admission:     h.Admission,
		Auth:          h.Auth,
		Body:          h.Body,
		OpenWait:      h.OpenWait,
		PreOpen:       h.PreOpen,
		UpstreamWait:  h.UpstreamWait,
		CallerWait:    h.CallerWait,
		WorkerOpenCPU: h.WorkerOpenCPU,
		BodyBytes:     h.BodyBytes,
	}
}

func allowedSealedResultRefused(why string) string {
	switch why {
	case health.RefusedAssetUnavailable,
		health.RefusedNoAsset,
		health.RefusedStateCanceled,
		health.RefusedStateExpired,
		health.RefusedStateFailed,
		health.RefusedStateUnknown,
		health.RefusedUntrustedLink:
		return why
	default:
		return ""
	}
}

func turnedDown(err error) bool {
	refusal, ok := errors.AsType[apierr.Error](err)
	return ok && refusal.Status/100 == 4
}

// why: sealed logs allow only known non-block empty-reply codes so unknown future vendor finish reasons never leak a prompt block.
var allowedSealedEmptyCodes = []string{
	"finish_stop",
	"finish_max_tokens",
	"finish_other",
	"finish_continuation",
	"finish_malformed_response",
	"finish_malformed_function_call",
	"finish_unexpected_tool_call",
	"finish_too_many_tool_calls",
	"finish_missing_thought_signature",
	"finish_pup_limited_disabled",
	"stream_truncated",
	"chunk_unreadable",
	"stream_ended_no_finish",
	"other",
}

func allowedSealedEmptyCode(code string) bool {
	return strings.HasPrefix(code, "stream_error_") || slices.Contains(allowedSealedEmptyCodes, code)
}

func allowedSealedChatErrorChunk(code chat.ErrorCode) bool {
	switch code {
	case chat.APIError,
		chat.BadGateway,
		chat.GatewayTimeout,
		chat.InsufficientQuota,
		chat.InternalError,
		chat.InternalServerError,
		chat.OverloadedError,
		chat.RateLimitError,
		chat.RateLimitExceeded,
		chat.ServerError,
		chat.ServerIsOverloaded,
		chat.ServiceUnavailable,
		chat.Timeout,
		chat.Status429,
		chat.Status500,
		chat.Status502,
		chat.Status503,
		chat.Status504:
		return true
	case chat.OtherErrorCode,
		chat.ContentFilter,
		chat.ContextLengthExceeded,
		chat.InvalidRequestError,
		chat.Status400,
		chat.Status401,
		chat.Status402,
		chat.Status403,
		chat.Status404,
		chat.Status408,
		chat.Status413,
		chat.Status422:
		return false
	}
	panic("worker: unknown chat.ErrorCode")
}

type chatErrorChunkEvent struct {
	model string
	host  string
	code  chat.ErrorCode
	shape *chat.RefusedShape
}

func (e relayEgress) reportChatErrorChunk(reports Reporter, ev chatErrorChunkEvent) {
	switch e {
	case egressPlain:
		reports.UpstreamErrorChunk(ev.model, ev.host, ev.code, ev.shape)
		return
	case egressSealed:
		if allowedSealedChatErrorChunk(ev.code) {
			reports.UpstreamErrorChunk(ev.model, ev.host, ev.code, nil)
		}
		return
	}
	panic("worker: unknown relayEgress")
}

func (e relayEgress) reportChatVendorRefusal(reports Reporter, ev refusalEvent) {
	refused, ok := errors.AsType[upstream.Refused](ev.err)
	if !ok {
		return
	}
	switch e {
	case egressPlain:
		if vendorFaults[ev.outcome] || refused.Sentence == apierr.RefusalSentenceMatched {
			logUpstreamRefusal(reports, ev.model, refused, ev.keyEnv)
		}
		return
	case egressSealed:
		if vendorFaults[ev.outcome] {
			logUpstreamRefusal(reports, ev.model, refused, ev.keyEnv)
		}
		return
	}
	panic("worker: unknown relayEgress")
}

func (e relayEgress) reportVendorRefusal(reports Reporter, ev refusalEvent) {
	switch e {
	case egressPlain:
		reportPlainVendorRefusal(reports, ev)
		return
	case egressSealed:
		reportSealedVendorRefusal(reports, ev)
		return
	}
	panic("worker: unknown relayEgress")
}

func logUpstreamRefusal(reports Reporter, model string, refused upstream.Refused, keyEnv string) {
	reports.VendorRefused(VendorRefusal{Model: model, Host: refused.Host, Status: refused.Status, Code: refused.PlainCode, Sentence: refused.Sentence, KeyEnv: keyEnv})
}

func logEmptyReply(reports Reporter, model, host, code, keyEnv string) {
	reports.VendorRefused(VendorRefusal{Model: model, Host: host, Status: http.StatusOK, Code: code, KeyEnv: keyEnv})
}

func reportPlainVendorRefusal(reports Reporter, ev refusalEvent) {
	if refused, ok := errors.AsType[upstream.Refused](ev.err); ok && (vendorFaults[ev.outcome] || ev.outcome == health.ClientError) {
		logUpstreamRefusal(reports, ev.model, refused, ev.keyEnv)
	}
	if empty, ok := errors.AsType[media.EmptyReply](ev.err); ok {
		logEmptyReply(reports, ev.model, empty.Host, upstream.PlainCode(empty.Reason), ev.keyEnv)
	}
}

func reportSealedVendorRefusal(reports Reporter, ev refusalEvent) {
	if turnedDown(ev.err) {
		return
	}
	if refused, ok := errors.AsType[upstream.Refused](ev.err); ok && vendorFaults[ev.outcome] {
		logUpstreamRefusal(reports, ev.model, refused, ev.keyEnv)
	}
	if empty, ok := errors.AsType[media.EmptyReply](ev.err); ok {
		code := upstream.PlainCode(empty.Reason)
		if allowedSealedEmptyCode(code) {
			logEmptyReply(reports, ev.model, empty.Host, code, ev.keyEnv)
		}
	}
}

func (e relayEgress) projectPoll(reports Reporter, route string, p jobs.Poll, err error) (jobs.Poll, error) {
	switch e {
	case egressPlain:
		if err == nil && p.Why != "" {
			reports.VideoRefused(route, p.Why)
		}
		if err == nil && p.Why == health.RefusedUntrustedLink {
			reports.LinkRefused(route, p.Link)
		}
		return p, err
	case egressSealed:
		return projectSealedPoll(reports, route, p, err)
	}
	panic("worker: unknown relayEgress")
}

func sealedPollErrorEndsJob(err error) bool {
	if errors.Is(err, apierr.ErrContentFilter) {
		return true
	}
	if refused, ok := errors.AsType[upstream.Refused](err); ok {
		return !refused.Transient() && refused.Status != http.StatusNotFound
	}
	if refusal, ok := errors.AsType[apierr.Error](err); ok {
		return refusal.Status/100 == 4 && refusal.Status != http.StatusNotFound && refusal.Status != http.StatusTooManyRequests
	}
	return false
}

func projectSealedPoll(reports Reporter, route string, p jobs.Poll, err error) (jobs.Poll, error) {
	if err != nil {
		if sealedPollErrorEndsJob(err) {
			return jobs.Unserved, nil
		}
		return jobs.Poll{}, err
	}
	out := jobs.Poll{Status: p.Status}
	if p.Status == jobs.Queued || p.Status == jobs.Running || p.Status == jobs.Completed {
		out.Progress = p.Progress
	}
	if p.Status == jobs.Completed {
		out.OutputURL, out.Cost = p.OutputURL, p.Cost
	}
	switch p.Failure {
	case 0:
	case jobs.Timeout:
		out.Failure = jobs.Timeout
	case jobs.UpstreamError, jobs.ContentFilter:
		out.Failure = jobs.UpstreamError
	}
	if p.Why == health.RefusedUntrustedLink {
		out.Why = health.RefusedUntrustedLink
		reports.VideoRefused(route, p.Why)
		reports.LinkRefused(route, p.Link)
	}
	return out, nil
}

func (w *InProcess) pollEgress(route string) relayEgress {
	if w.inEnclave || w.sealsClipsOf(route) {
		return egressSealed
	}
	return egressPlain
}
