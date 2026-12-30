package openaihosts

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/health"
	"morse/backend/internal/openaicompat"
	"morse/backend/internal/podstate"
	"morse/backend/internal/upstream"
)

// why: the gateway holds one generation and two waiting places per model and answers 429 with a Retry-After past that,
// which is the customer's to act on: a 429 with that header lets the OpenAI and Anthropic SDKs wait and send again.
var ErrHostedBusy = apierr.Error{Status: http.StatusTooManyRequests, Type: apierr.ErrUpstreamBusy.Type, Code: apierr.ErrUpstreamBusy.Code, Message: "This model is answering as many requests as it can at once. Retry after the time in the Retry-After header."}

const longestHostedWait = time.Minute

type HostedBusy struct{ After time.Duration }

func (b HostedBusy) Error() string       { return ErrHostedBusy.Error() }
func (b HostedBusy) Unwrap() error       { return ErrHostedBusy }
func (b HostedBusy) Wait() time.Duration { return b.After }

func hostedBusy(h http.Header) HostedBusy {
	seconds, err := strconv.Atoi(strings.TrimSpace(h.Get("Retry-After")))
	if err != nil || seconds < 1 {
		return HostedBusy{After: time.Second}
	}
	return HostedBusy{After: min(time.Duration(seconds)*time.Second, longestHostedWait)}
}

// why: a gateway whose engine is not ready answers 503, which the client sees as upstream_busy like any vendor's
// 503, but it is an outage and not a full host, so provider_health records it as upstream_error and the busy alarm
// counts only the 429s of full slots. The lone endpoint's quick retry still treats it as busy, as it did before.
type hostedNotReady struct{ reply apierr.Error }

func (n hostedNotReady) Error() string               { return n.reply.Error() }
func (n hostedNotReady) Unwrap() error               { return n.reply }
func (hostedNotReady) HealthOutcome() health.Outcome { return health.UpstreamError }
func (hostedNotReady) RetriesAs() health.Outcome     { return health.UpstreamBusy }

// why: an attested GPU host generates a fresh X-Wing key in RAM at each start, so 400 unopenable_body (from a
// rotated key or damaged body) must trigger re-verification and retry rather than being treated as a client 400.
type HostedKeyChanged struct{ reply apierr.Error }

func (k HostedKeyChanged) Error() string               { return k.reply.Error() }
func (k HostedKeyChanged) Unwrap() error               { return k.reply }
func (HostedKeyChanged) HealthOutcome() health.Outcome { return health.UpstreamError }
func (HostedKeyChanged) RetriesAs() health.Outcome     { return health.UpstreamBusy }
func (HostedKeyChanged) KeyChanged() bool              { return true }

func HostedRefusal(r upstream.Reply) error { return hostedRefusal(r) }

func hostedRefusal(r upstream.Reply) error {
	if r.Status == http.StatusServiceUnavailable {
		return hostedNotReady{apierr.SanitizedUpstreamError(r.Status, r.Body)}
	}
	// why: modelhost names a code in every 404 it writes, so a 404 without one came from the proxy in front of the
	// gateway, as RunPod's empty 404s did while the pod was out of its reach. The gateway never saw the chat, so it is
	// an upstream_error, which fails over and counts against the gateway's circuit, not a refusal of the chat.
	if r.Status == http.StatusNotFound && apierr.VendorCodeOf(r.Body) == "" {
		return apierr.ErrUpstream
	}
	if r.Status == http.StatusTooManyRequests {
		busy := hostedBusy(r.Header)
		if r.Header.Get("X-Modelhost-Hand-Back") == "1" && apierr.VendorCodeOf(r.Body) == "worker_busy" {
			return podstate.HandBack{Cause: busy}
		}
		return busy
	}
	if r.Status == http.StatusBadRequest || r.Status == http.StatusUnprocessableEntity {
		switch apierr.VendorCodeOf(r.Body) {
		case "unopenable_body":
			if r.Status == http.StatusBadRequest {
				return HostedKeyChanged{reply: apierr.ErrUpstream}
			}
		case "unsupported_request_encoding":
			if r.Status == http.StatusBadRequest {
				return apierr.ErrUpstream
			}
		case "invalid_tool_schema":
			return apierr.Invalid(400, "invalid_request", "This model could not compile the supplied function schema.").Naming("tools")
		case "tool_choice_not_supported":
			return apierr.Invalid(400, "unsupported_parameter", "This model cannot honor the requested tool choice with these tools and reasoning settings.").Naming("tool_choice")
		case "strict_tools_not_supported":
			return apierr.Invalid(400, "unsupported_parameter", "This model cannot guarantee a strict function schema.").Naming("tools")
		case "tool_type_not_supported":
			return apierr.Invalid(400, "unsupported_parameter", "This model accepts function tools only.").Naming("tools")
		case "unknown_tool_choice":
			return apierr.Invalid(400, "invalid_request", "tool_choice names a function that is not in tools.").Naming("tool_choice")
		case "tool_result_without_call":
			return apierr.Invalid(400, "invalid_request", "A tool message answers a tool_call_id that no tool call of the assistant message before it names.").Naming("messages")
		case "max_tokens_too_large":
			return apierr.Invalid(400, "invalid_parameter", "max_tokens is above this model's output limit.").Naming("max_tokens")
		case "too_many_tools":
			return openaicompat.ErrTooManyHostedTools
		case "invalid_response_schema":
			return apierr.Invalid(400, "invalid_request", "This model could not compile the response_format schema: it must be a JSON Schema object (draft 2020-12) whose references stay inside it.").Naming("response_format")
		case "schema_over_limit":
			return apierr.Invalid(400, "schema_over_limit", "A JSON schema in this request is past this model's limit of 64 KiB, 32 levels, 2,000 objects and arrays with its references expanded, or 1,000 characters in one pattern, or the schemas in this request take too much work to compile together.")
		case "unsupported_response_schema":
			return apierr.Invalid(400, "unsupported_parameter", unenforcedSchema(r.Body)).Naming("response_format")
		}
	}
	return apierr.SanitizedUpstreamError(r.Status, r.Body)
}

var schemaKeyword = regexp.MustCompile(`^\$?[A-Za-z]{1,32}$`)

func unenforcedSchema(body []byte) string {
	var reply struct {
		Error struct{ Param string }
	}
	json.Unmarshal(body, &reply)
	what := "a keyword in the response_format schema"
	if schemaKeyword.MatchString(reply.Error.Param) {
		what = "the JSON Schema keyword " + reply.Error.Param + " in the response_format schema"
	}
	return "This model cannot enforce " + what + ", so its reply could break the schema. Send a schema without it, or use response_format json_object and check the reply yourself."
}
