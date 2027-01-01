package worker

import (
	"cmp"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"

	"morse/backend/internal/capped"
	"morse/backend/internal/chat"
	"morse/backend/internal/e2ee/ehbp"
	"morse/backend/internal/e2ee/ehbp/ehbpclient"
	"morse/backend/internal/health"
	"morse/backend/internal/sse"
)

// why: net/http keeps HTTP/2 StreamError internal and matches callers via As on these three fields (net/http/h2_error_test.go).
type h2StreamError struct {
	StreamID uint32
	Code     uint32
	Cause    error
}

func (h2StreamError) Error() string { return "" }

func MidstreamReasonOf(err error) health.MidstreamReason {
	switch {
	case err == nil:
		return health.MidstreamOther
	case hasErrorChunk(err):
		return health.MidstreamVendorError
	case errors.Is(err, sse.ErrTruncated), errors.Is(err, ehbp.ErrTruncated):
		return health.MidstreamEndedEarly
	case isConnectionReset(err):
		return health.MidstreamConnectionReset
	case isUnreadableChunk(err):
		return health.MidstreamUnreadableChunk
	case errors.Is(err, errEmptyReply):
		return health.MidstreamEmptyReply
	}
	return health.MidstreamOther
}

func isConnectionReset(err error) bool {
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.ETIMEDOUT) ||
		errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, http.ErrBodyReadAfterClose) {
		return true
	}
	if _, ok := errors.AsType[h2StreamError](err); ok {
		return true
	}
	if _, ok := errors.AsType[tls.AlertError](err); ok {
		return true
	}
	if _, ok := errors.AsType[net.Error](err); ok {
		return true
	}
	return strings.Contains(err.Error(), "http2: server sent GOAWAY")
}

func hasErrorChunk(err error) bool {
	_, ok := errors.AsType[chat.ErrorChunk](err)
	return ok
}

func reportMidstreamBreak(reports Reporter, a attempt, outcome health.Outcome, err error) {
	if a.call.Stream && outcome == health.MidstreamBreak {
		reports.MidstreamBreak(cmp.Or(string(a.route.model), a.call.Model), cmp.Or(a.route.host, string(a.route.endpoint)), MidstreamReasonOf(err))
	}
}

func (e relayEgress) reportUpstreamErrorChunk(reports Reporter, a attempt, chunk chat.ErrorChunk) {
	var shape *chat.RefusedShape
	if chunk.RefusesRequest() {
		s := a.call.RefusedShape()
		shape = &s
	}
	e.reportChatErrorChunk(reports, chatErrorChunkEvent{
		model: a.call.Model,
		host:  cmp.Or(a.route.host, string(a.route.endpoint)),
		code:  chunk.Code,
		shape: shape,
	})
}

func isUnreadableChunk(err error) bool {
	if errors.Is(err, chat.ErrUnreadableChunk) || errors.Is(err, sse.ErrTooLarge) ||
		errors.Is(err, capped.ErrTooLarge) || errors.Is(err, chat.ErrUnsealedReply) ||
		errors.Is(err, ehbpclient.ErrOpen) {
		return true
	}
	if _, ok := errors.AsType[*json.SyntaxError](err); ok {
		return true
	}
	if _, ok := errors.AsType[*json.UnmarshalTypeError](err); ok {
		return true
	}
	_, ok := errors.AsType[*json.InvalidUnmarshalError](err)
	return ok
}
