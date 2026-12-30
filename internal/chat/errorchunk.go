package chat

import (
	"context"
	"encoding/json"
	"errors"

	"morse/backend/internal/enum"
)

// why: Morph's router reports backend schema-compilation errors as 429 service_overloaded, the same status and code it
// sends under real load. Wrapping the refusal keeps ErrUpstreamBusy for failover and client replies while telling the
// worker, keypool and breaker that a schema in the request may have triggered it.
type SchemaOverload struct{ Err error }

func (e SchemaOverload) Error() string { return e.Err.Error() }
func (e SchemaOverload) Unwrap() error { return e.Err }

type priorRequestRefusedKey struct{}

func WithPriorRequestRefused(ctx context.Context) context.Context {
	return context.WithValue(ctx, priorRequestRefusedKey{}, true)
}

func PriorRequestRefused(ctx context.Context) bool {
	refused, _ := ctx.Value(priorRequestRefusedKey{}).(bool)
	return refused
}

type ErrorChunk struct{ Code ErrorCode }

var ErrUnreadableChunk = errors.New("chat: could not read an upstream chunk")

type unreadableChunk struct{ err error }

func (e *unreadableChunk) Error() string   { return e.err.Error() }
func (e *unreadableChunk) Unwrap() []error { return []error{e.err, ErrUnreadableChunk} }

func UnreadableChunk(err error) error {
	if err == nil || errors.Is(err, ErrUnreadableChunk) {
		return err
	}
	return &unreadableChunk{err: err}
}

// why: MORS-8510. A vendor can open a reply and report an error before any text, so bytes may be out though the vendor
// said nothing. Such a call is billed only the tokens the vendor reported, like one whose vendor sent only an error.
type NothingSaid struct{ Err error }

func (e NothingSaid) Error() string { return e.Err.Error() }
func (e NothingSaid) Unwrap() error { return e.Err }

func (e ErrorChunk) Error() string {
	return "chat: the upstream stream carried an error chunk, code " + e.Code.String()
}

// why: Relace opens a stream with 200 and then sends the 400 it would have answered a whole request as the first event,
// so the code alone says the vendor judged the request and did not break (MORS-8457).
func (e ErrorChunk) RefusesRequest() bool { return e.Code == Status400 }

type ErrorCode uint8

const (
	OtherErrorCode ErrorCode = iota
	APIError
	BadGateway
	ContentFilter
	ContextLengthExceeded
	GatewayTimeout
	InsufficientQuota
	InternalError
	InternalServerError
	InvalidRequestError
	OverloadedError
	RateLimitError
	RateLimitExceeded
	ServerError
	ServerIsOverloaded
	ServiceUnavailable
	Timeout
	Status400
	Status401
	Status402
	Status403
	Status404
	Status408
	Status413
	Status422
	Status429
	Status500
	Status502
	Status503
	Status504
)

var errorCodeNames = enum.Names[ErrorCode]{
	OtherErrorCode:        "other",
	APIError:              "api_error",
	BadGateway:            "bad_gateway",
	ContentFilter:         "content_filter",
	ContextLengthExceeded: "context_length_exceeded",
	GatewayTimeout:        "gateway_timeout",
	InsufficientQuota:     "insufficient_quota",
	InternalError:         "internal_error",
	InternalServerError:   "internal_server_error",
	InvalidRequestError:   "invalid_request_error",
	OverloadedError:       "overloaded_error",
	RateLimitError:        "rate_limit_error",
	RateLimitExceeded:     "rate_limit_exceeded",
	ServerError:           "server_error",
	ServerIsOverloaded:    "server_is_overloaded",
	ServiceUnavailable:    "service_unavailable",
	Timeout:               "timeout",
	Status400:             "400",
	Status401:             "401",
	Status402:             "402",
	Status403:             "403",
	Status404:             "404",
	Status408:             "408",
	Status413:             "413",
	Status422:             "422",
	Status429:             "429",
	Status500:             "500",
	Status502:             "502",
	Status503:             "503",
	Status504:             "504",
}

func (c ErrorCode) String() string { return errorCodeNames.String(c) }

func ErrorChunkCoded(code string) ErrorChunk {
	known, _ := errorCodeNames.Parse(code)
	return ErrorChunk{Code: known}
}

func ErrorChunkOf(object json.RawMessage) ErrorChunk {
	var e struct {
		Code json.RawMessage `json:"code"`
	}
	if json.Unmarshal(object, &e) != nil {
		return ErrorChunk{}
	}
	var name string
	if json.Unmarshal(e.Code, &name) == nil {
		return ErrorChunkCoded(name)
	}
	var status int
	if json.Unmarshal(e.Code, &status) == nil {
		return ErrorChunkCoded(string(e.Code))
	}
	return ErrorChunk{}
}
