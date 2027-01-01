package apierr

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"morse/backend/internal/enum"
)

const MaxErrorBody = 64 << 10

type BalanceShortfall struct {
	RequiredMicros  int64
	AvailableMicros *int64
}

func (s BalanceShortfall) RequiredUSD() string { return formatMicrosUSD(s.RequiredMicros) }

func (s BalanceShortfall) AvailableUSD() (string, bool) {
	if s.AvailableMicros == nil {
		return "", false
	}
	return formatMicrosUSD(*s.AvailableMicros), true
}

func FormatMicrosDollarText(m int64) string {
	sign := ""
	if m < 0 {
		sign, m = "-", -m
	}
	whole, fraction := m/1_000_000, m%1_000_000
	trimmed := strings.TrimRight(fmt.Sprintf("%06d", fraction), "0")
	for len(trimmed) < 2 {
		trimmed += "0"
	}
	return fmt.Sprintf("%s$%d.%s", sign, whole, trimmed)
}

func formatMicrosUSD(m int64) string {
	sign := ""
	if m < 0 {
		sign, m = "-", -m
	}
	whole, fraction := m/1_000_000, m%1_000_000
	if fraction == 0 {
		return fmt.Sprintf("%s%d", sign, whole)
	}
	return fmt.Sprintf("%s%d.%s", sign, whole, strings.TrimRight(fmt.Sprintf("%06d", fraction), "0"))
}

type Error struct {
	Status    int
	Type      string
	Code      string
	Message   string
	Reason    string
	Param     string
	Shortfall *BalanceShortfall
}

func (e Error) Error() string { return fmt.Sprintf("%d %s", e.Status, e.Code) }

type errorEnvelope struct {
	Error errorBody `json:"error"`
}

type errorBody struct {
	Message         string          `json:"message"`
	Type            string          `json:"type"`
	Param           *string         `json:"param"`
	Code            string          `json:"code"`
	Reason          string          `json:"reason,omitempty"`
	RequiredMicros  *int64          `json:"required_micros,omitempty"`
	RequiredUSD     json.RawMessage `json:"required_usd,omitempty"`
	AvailableMicros *int64          `json:"available_micros,omitempty"`
	AvailableUSD    json.RawMessage `json:"available_usd,omitempty"`
}

func (e Error) Envelope() []byte {
	var param *string
	if e.Param != "" {
		param = &e.Param
	}
	errBody := errorBody{Message: e.Message, Type: e.Type, Param: param, Code: e.Code, Reason: e.Reason}
	if s := e.Shortfall; s != nil {
		req := s.RequiredMicros
		errBody.RequiredMicros = &req
		errBody.RequiredUSD = json.RawMessage(s.RequiredUSD())
		if usd, has := s.AvailableUSD(); has {
			avail := *s.AvailableMicros
			errBody.AvailableMicros = &avail
			errBody.AvailableUSD = json.RawMessage(usd)
		}
	}
	body, _ := json.Marshal(errorEnvelope{errBody})
	return body
}

func (e Error) Naming(param string) Error {
	e.Param = param
	return e
}

func (e Error) EnvelopeWith(field string, value any) []byte {
	envelope := map[string]any{}
	json.Unmarshal(e.Envelope(), &envelope)
	envelope[field] = value
	body, _ := json.Marshal(envelope)
	return body
}

func WriteJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}

func WriteError(w http.ResponseWriter, e Error) { WriteEnvelope(w, e.Status, e.Envelope()) }

const HeaderShouldRetry = "X-Should-Retry"

// why: Claude Code resends a 401 for about 2.5 minutes before it says so (2.1.331, 2026-11-24), unless the reply
// carries x-should-retry: false, as Anthropic's does. Both vendors' SDKs read the header.
var resendCannotFix = map[int]bool{
	http.StatusBadRequest: true, http.StatusUnauthorized: true, http.StatusForbidden: true, http.StatusNotFound: true,
	http.StatusRequestEntityTooLarge: true, http.StatusUnprocessableEntity: true,
}

func WriteEnvelope(w http.ResponseWriter, status int, envelope []byte) {
	w.Header().Set("Content-Type", "application/json")
	if resendCannotFix[status] {
		w.Header().Set(HeaderShouldRetry, "false")
	}
	w.WriteHeader(status)
	w.Write(envelope)
}

func SetRetryAfter(w http.ResponseWriter, retryAfter time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(RetrySeconds(retryAfter)))
}

func RetrySeconds(retryAfter time.Duration) int { return max(1, int(math.Ceil(retryAfter.Seconds()))) }

func Invalid(status int, code, message string) Error {
	return Error{Status: status, Type: "invalid_request_error", Code: code, Message: message}
}

func Unfunded(message string) Error {
	return Error{Status: 402, Type: "insufficient_balance", Code: "insufficient_balance", Message: message}
}

func Limited(code, message string) Error {
	return Error{Status: 429, Type: "requests", Code: code, Message: message}
}

var (
	ErrContextLengthExceeded = Invalid(400, "context_length_exceeded", "The conversation is too long for this model.")
	ErrContentFilter         = Invalid(400, "content_filter", "The model provider declined this request.")
	ErrNoImage               = Invalid(400, "no_image", "The model didn't draw anything. Try a more specific prompt.")
	ErrPromptRefused         = Error{Status: 400, Type: "invalid_request_error", Code: "content_filter", Reason: "prompt_refused", Message: "Morse's prompt check declined this request. Change the prompt and send it again."}
	ErrPictureRefused        = Error{Status: 400, Type: "invalid_request_error", Code: "content_filter", Reason: "picture_refused", Message: "Morse's picture check declined this request. Change the prompt or the picture and send it again."}
	ErrPromptCheckDown       = Error{Status: 503, Type: "server_error", Code: "prompt_check_unavailable", Message: "Morse's prompt check can't run right now, so this model made nothing. Try again in a few minutes."}
	ErrInvalidRequest        = Invalid(400, "invalid_request", "The model provider rejected the request.")
	ErrMalformedRequest      = Invalid(400, "invalid_request", "A message, part, or tool has a shape this model does not take. The proxy refused the request before sending it to the model provider.")
	ErrRemoteMedia           = Invalid(400, "remote_media", "Media must be attached as inline data, not linked by URL.")
	ErrRequestTooLarge       = Invalid(413, "request_too_large", "Request body is too large.")
	ErrRateLimited           = Limited("rate_limit_exceeded", "Rate limit reached for this account. Retry after the time in the Retry-After header.")
	ErrUpstreamUnavailable   = Error{Status: 502, Type: "upstream_error", Code: "upstream_unavailable", Message: "The model provider is unavailable."}
	ErrUpstreamRefused       = Error{Status: 502, Type: "upstream_error", Code: "upstream_refused", Message: "The model provider refused this request."}
	ErrUpstreamBusy          = Error{Status: 503, Type: "upstream_error", Code: "upstream_busy", Message: "The model provider is busy. Try again shortly."}
	ErrUpstream              = Error{Status: 502, Type: "upstream_error", Code: "upstream_error", Message: "The upstream model server failed."}
	ErrUnattested            = Error{Status: 503, Type: "upstream_error", Code: "upstream_unattested", Message: "The attested model endpoint could not be verified. Try again shortly."}
	ErrUpstreamRetention     = Error{Status: 502, Type: "upstream_error", Code: "upstream_retention", Message: "The model provider did not confirm zero data retention."}
	ErrModelNotFound         = Invalid(404, "model_not_found", "The requested model does not exist.")
	ErrModelPaused           = Error{Status: 503, Type: "server_error", Code: "model_paused", Message: "The host that served this model stopped serving it, so Morse has paused it. Choose another model."}
	ErrInvalidBody           = Invalid(400, "invalid_request_body", "Request body must be a JSON object with a non-empty string model.")
	ErrUnavailable           = Error{Status: 503, Type: "server_error", Code: "service_unavailable", Message: "The service is temporarily unable to authorize requests. Try again shortly."}
	ErrShuttingDown          = Error{Status: 503, Type: "server_error", Code: "service_unavailable", Message: "The service is restarting and cut this request before it began. Retry it."}
	ErrUnavailableHere       = Error{Status: 403, Type: "region", Code: "service_unavailable_in_region", Message: "Morse isn't available in your country or region."}
)

// why: shares upstream_unavailable's code, so clients read one code, and differs in its message, so errors.Is tells the
// worker and the key pool that the vendor stopped serving the endpoint's model, not that it refused the key.
var ErrEndpointGone = Error{Status: 502, Type: "upstream_error", Code: "upstream_unavailable", Message: "The model provider no longer serves this model."}

func InvalidParameter(message string) Error { return Invalid(400, "invalid_parameter", message) }

type Family struct{ Busy, Unavailable, Failed Error }

func (f Family) Of(status int) Error {
	switch status {
	case 429:
		return f.Busy
	case 402:
		return f.Unavailable
	}
	return f.Failed
}

type Table map[error]Error

func (t Table) Of(err error) error {
	if refusal, ok := t.Find(err); ok {
		return refusal
	}
	return err
}

func (t Table) Find(err error) (Error, bool) {
	for sentinel, refusal := range t {
		if errors.Is(err, sentinel) {
			return refusal, true
		}
	}
	return Error{}, false
}

func Refusal(err error, fallback Error) (refusal Error, carried bool) {
	if errors.As(err, &refusal) {
		return refusal, true
	}
	return fallback, false
}

// why: policy_violation is Abliteration's 403 for a matched safety policy; the same input is refused again, so it is the
// prompt's refusal, not the endpoint's.
var vendorCodes = map[string]Error{
	"context_length_exceeded":        ErrContextLengthExceeded,
	"content_filter":                 ErrContentFilter,
	"content_policy_violation":       ErrContentFilter,
	"invalid_prompt":                 ErrContentFilter,
	"bio_policy":                     ErrContentFilter,
	"misalignment_policy_violation":  ErrContentFilter,
	"image_content_policy_violation": ErrContentFilter,
	"moderation_blocked":             ErrContentFilter,
	"policy_violation":               ErrContentFilter,
	"rate_limit_exceeded":            ErrUpstreamBusy,
	"rate_limit_error":               ErrUpstreamBusy,
	"server_is_overloaded":           ErrUpstreamBusy,
	"overloaded_error":               ErrUpstreamBusy,
	"insufficient_quota":             ErrUpstreamUnavailable,
	"credit_balance_exhausted":       ErrUpstreamUnavailable,
	"model_forbidden":                ErrUpstreamUnavailable,
	"model_zdr_not_supported":        ErrUpstreamUnavailable,
	"invalid_image":                  Invalid(400, "invalid_image", "An image in messages could not be read. Check the image data and format.").Naming("messages"),
	"invalid_image_format":           Invalid(400, "invalid_image_format", "An image in messages uses an unsupported format. Send PNG, JPEG, GIF, or WebP.").Naming("messages"),
	"invalid_base64_image":           Invalid(400, "invalid_base64_image", "An image in messages contains invalid base64 data.").Naming("messages"),
	"invalid_image_url":              Invalid(400, "invalid_image_url", "An image in messages has an invalid URL or data URI.").Naming("messages"),
	"image_too_large":                Invalid(400, "image_too_large", "An image in messages exceeds the model's size or dimension limit.").Naming("messages"),
	"image_too_small":                Invalid(400, "image_too_small", "An image in messages is smaller than the model's minimum dimensions.").Naming("messages"),
	"image_parse_error":              Invalid(400, "image_parse_error", "An image in messages could not be decoded.").Naming("messages"),
	"invalid_image_mode":             Invalid(400, "invalid_image_mode", "An image in messages uses an unsupported color mode.").Naming("messages"),
	"image_file_too_large":           Invalid(400, "image_file_too_large", "An image file in messages exceeds the maximum allowed file size.").Naming("messages"),
	"unsupported_image_media_type":   Invalid(400, "unsupported_image_media_type", "An image in messages has an unsupported media type. Send PNG, JPEG, GIF, or WebP.").Naming("messages"),
	"empty_image_file":               Invalid(400, "empty_image_file", "An image in messages is empty.").Naming("messages"),
	"failed_to_download_image":       Invalid(400, "failed_to_download_image", "An image in messages could not be fetched. Attach the image as inline data instead.").Naming("messages"),
	"image_file_not_found":           Invalid(400, "image_file_not_found", "An image referenced in messages could not be found.").Naming("messages"),
}

func VendorCode(code string) (Error, bool) {
	e, ok := vendorCodes[code]
	return e, ok
}

var contextOverflowMessages = []*regexp.Regexp{
	regexp.MustCompile(`^prompt is too long(?:: \d+ tokens > (?P<window>\d+) maximum)?`),
	regexp.MustCompile(`^The input token count (?:\(\d+\) )?exceeds the maximum number of tokens allowed(?: \(?(?P<window>\d+)\)?)?`),
	regexp.MustCompile(`^This (?:model|endpoint)'s maximum (?:context|prompt) length is (?P<window>\d+)`),
	regexp.MustCompile(`^'max_tokens' or 'max_completion_tokens' is too large: \d+\. This model's maximum context length is (?P<window>\d+)`),
	regexp.MustCompile(`^Input length \(\d+\) exceeds model's maximum context length(?: \((?P<window>\d+)\))?`),
	regexp.MustCompile(`^The input \(\d+ tokens\) is longer than the model's context length(?: \((?P<window>\d+) tokens\))?`),
	regexp.MustCompile(`^Requested token count exceeds the model's maximum context length(?: of (?P<window>\d+) tokens)?`),
}

// why: Morph answers a model it stopped serving with 400 "Model 'morph-ergo' is not served by this endpoint", hosts such
// as Lyber and Phala with 404 model_not_found, and Novita with 404 and a top-level reason (Dec 31, 2026). Morse only
// sends configured upstream model names, so the request causes none of them and all move the call to a backup.
var unservedModel = regexp.MustCompile(`^Model '[^']*' is not served by this endpoint`)

func isEndpointGone(status int, reply vendorReply) bool {
	return status == 400 && unservedModel.MatchString(reply.message) ||
		status == 404 && (slices.Contains(reply.codes, "model_not_found") || reply.reason == "MODEL_NOT_FOUND")
}

// why: Novita answers a model its key may not use with 403 {"code":403,"reason":"ACCESS_DENY","message":"access
// deny","metadata":{"reason":"model: minimax/minimax-m3 access denied"}} (captured 2026-11-23), which no request causes.
var deniedModel = regexp.MustCompile(`^model: \S+ access denied$`)

// why: xAI answers a declined prompt and a refused key with one 403 code, permission-denied, so only its sentence tells
// them apart. These two are quoted in github.com/NousResearch/hermes-agent/pull/180035; the second goes on to name the
// check that failed. Any other sentence stays a refusal of ours, so a refused key still rings.
var promptRefusal = regexp.MustCompile(`^(?:(?:I['’]m sorry, )?I can['’]t help with that request\b|Content violates usage guidelines\b)`)

type RefusalSentence uint8

const (
	NoRefusalSentence RefusalSentence = iota
	RefusalSentenceMatched
	RefusalSentenceUnmatched
)

var refusalSentences = enum.Names[RefusalSentence]{NoRefusalSentence: "none", RefusalSentenceMatched: "matched", RefusalSentenceUnmatched: "unmatched"}

func (s RefusalSentence) String() string { return refusalSentences.String(s) }

func ReadRefusalSentence(status int, vendorBody []byte) RefusalSentence {
	reply, _ := readVendorReply(vendorBody)
	return reply.refusalSentence(status)
}

func (r vendorReply) refusalSentence(status int) RefusalSentence {
	switch {
	case status != 403 || !r.flat:
		return NoRefusalSentence
	case promptRefusal.MatchString(r.message):
		return RefusalSentenceMatched
	}
	return RefusalSentenceUnmatched
}

type vendorReply struct {
	codes   []string
	reason  string
	message string
	param   string
	denial  string
	topCode string
	flat    bool
}

func readVendorReply(body []byte) (vendorReply, bool) {
	var top struct {
		Error    json.RawMessage `json:"error"`
		Message  json.RawMessage `json:"message"`
		Reason   json.RawMessage `json:"reason"`
		Metadata json.RawMessage `json:"metadata"`
		Code     json.RawMessage `json:"code"`
	}
	if json.Unmarshal(body, &top) != nil {
		return vendorReply{}, false
	}
	// why: xAI answers {"code":"...","error":"<message>"}, so the code sits beside a string error, not inside an object.
	if message := text(top.Error); message != "" {
		return vendorReply{message: message, topCode: text(top.Code), flat: true}, true
	}
	var nested struct {
		Code, Type, Message, Param json.RawMessage
	}
	json.Unmarshal(top.Error, &nested)
	r := vendorReply{
		codes:   []string{text(nested.Code), text(nested.Type)},
		message: text(nested.Message),
		param:   text(nested.Param),
		topCode: text(top.Code),
		reason:  text(top.Reason),
	}
	if r.reason == "ACCESS_DENY" {
		// why: another host's metadata is a string or a list; decoding it as an object failed the whole body.
		var metadata struct {
			Reason json.RawMessage `json:"reason"`
		}
		json.Unmarshal(top.Metadata, &metadata)
		r.denial = text(metadata.Reason)
	}
	if r.message == "" {
		r.message = text(top.Message)
	}
	return r, true
}

func text(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

func (r vendorReply) overflowsContext() bool {
	for _, pattern := range contextOverflowMessages {
		if pattern.MatchString(r.message) {
			return true
		}
	}
	return false
}

func VendorCodeOf(vendorBody []byte) string {
	reply, ok := readVendorReply(vendorBody)
	if !ok {
		return ""
	}
	for _, code := range reply.codes {
		if code != "" {
			return code
		}
	}
	return ""
}

func VendorCodeToLog(vendorBody []byte) string {
	if code := VendorCodeOf(vendorBody); code != "" {
		return code
	}
	reply, _ := readVendorReply(vendorBody)
	return reply.topCode
}

func StatedWindow(status int, vendorBody []byte) int {
	if SanitizedUpstreamError(status, vendorBody) != ErrContextLengthExceeded {
		return 0
	}
	reply, _ := readVendorReply(vendorBody)
	for _, pattern := range contextOverflowMessages {
		if m := pattern.FindStringSubmatch(reply.message); m != nil {
			window, _ := strconv.Atoi(m[pattern.SubexpIndex("window")])
			return window
		}
	}
	return 0
}

func SanitizedUpstreamError(status int, vendorBody []byte) Error {
	if reply, ok := readVendorReply(vendorBody); status/100 == 4 && ok {
		for _, code := range reply.codes {
			if e, ok := VendorCode(code); ok {
				return e
			}
		}
		if status == 400 && reply.overflowsContext() {
			return ErrContextLengthExceeded
		}
		if isEndpointGone(status, reply) {
			return ErrEndpointGone
		}
		if status == 403 && deniedModel.MatchString(reply.denial) {
			return ErrUpstreamUnavailable
		}
		if reply.refusalSentence(status) == RefusalSentenceMatched {
			return ErrContentFilter
		}
		if status == 400 || status == 422 {
			if e, ok := classifyUpstream400(reply); ok {
				return e
			}
		}
	}
	switch {
	case status == 413:
		return ErrRequestTooLarge
	case status == 429 || status == 503 || status == 529:
		return ErrUpstreamBusy
	case status == 401 || status == 402:
		return ErrUpstreamUnavailable
	case status == 403 || status == 404:
		return ErrUpstreamRefused
	case status/100 == 4:
		return ErrInvalidRequest
	default:
		return ErrUpstream
	}
}
