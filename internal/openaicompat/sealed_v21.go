package openaicompat

import (
	"context"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"slices"
	"strings"

	"morse/backend/internal/apierr"
	"morse/backend/internal/chat"
	"morse/backend/internal/exactjson"
	"morse/backend/internal/jcs"
	"morse/backend/internal/sse"
)

const (
	answerStream = "text/event-stream"
	answerJSON   = "application/json"
)

// why: E2EE 2.1 forbids falling back, so a V21Sealer picks the version before anything is sent and never moves to
// another after a failure (Phala private-ai-gateway spec/e2ee-v2.md §10).
type V21Sealer interface {
	Sealer
	SealV21(call func(Sealing) error) error
}

type BoundSealing interface {
	Sealing
	BindBody(body []byte) error
	CheckMAC(object []byte) error
}

var errBodyNotIJSON = apierr.InvalidParameter("This model's encryption carries only well-formed Unicode text, integers from -9007199254740991 to 9007199254740991 and numbers a double holds. Fix the text or send a smaller number.")

type admittedToV21 struct{}

type admission struct{ sent bool }

// why: the switch is read per caller as the chat opens, and a Sender is shared by every call of its route. A reply
// the sender opened can still fail as the Provider converts it, so keep marks that failure as one of a sent chat.
func admitting(ctx context.Context, c chat.Call) (admitted context.Context, keep func(error) error) {
	a := &admission{}
	if !c.AdmitsE2EEV21 {
		return ctx, a.keep
	}
	return context.WithValue(ctx, admittedToV21{}, a), a.keep
}

func (a *admission) keep(err error) error {
	if !a.sent || errors.Is(err, chat.ErrSentOnce) {
		return err
	}
	return markSent(err)
}

func sent(ctx context.Context, seal Sealing) {
	if a, ok := ctx.Value(admittedToV21{}).(*admission); ok {
		_, a.sent = seal.(BoundSealing)
	}
}

func (s SealedSender) sealed(ctx context.Context, call func(Sealing) error) error {
	if v21, ok := s.Sealer.(V21Sealer); ok && ctx.Value(admittedToV21{}) != nil {
		return v21.SealV21(call)
	}
	return s.Sealer.Seal(call)
}

func bind(seal Sealing, body []byte) error {
	bound, ok := seal.(BoundSealing)
	if !ok {
		return nil
	}
	decoded, err := jcs.DecodeIJSON(body)
	if err == nil && !safeIntegers(decoded) {
		return errBodyNotIJSON
	}
	if err == nil {
		err = bound.BindBody(body)
	}
	if errors.Is(err, jcs.ErrNotIJSON) {
		return errBodyNotIJSON
	}
	return err
}

// why: RFC 8785 rounds a large integer into another number, and Phala's gateway answers e2ee_body_mismatch past
// ±(2^53−1), one inside its spec's ±2^53 (private-ai-gateway src/aggregator/service/e2ee_crypto.rs).
func safeIntegers(v any) bool {
	switch t := v.(type) {
	case json.Number:
		if strings.ContainsAny(t.String(), ".eE") {
			return true
		}
		i, err := t.Int64()
		return err == nil && i >= -exactjson.MaxSafeInteger && i <= exactjson.MaxSafeInteger
	case []any:
		return !slices.ContainsFunc(t, func(e any) bool { return !safeIntegers(e) })
	case map[string]any:
		for _, e := range t {
			if !safeIntegers(e) {
				return false
			}
		}
	}
	return true
}

// why: 2.1 reads a choice's index by JSON number value, so 1.0 is 1, and takes the array position when it is no
// non-negative safe integer (Phala private-ai-gateway spec/e2ee-v2.md §10.5).
func indexByValue(raw json.RawMessage, position int) int {
	var n float64
	if isNumber(raw) && json.Unmarshal(raw, &n) == nil && n >= 0 && n <= exactjson.MaxSafeInteger && n == math.Trunc(n) {
		return int(n)
	}
	return position
}

func sentOnce(seal Sealing, err error) error {
	if _, ok := seal.(BoundSealing); !ok {
		return err
	}
	return markSent(err)
}

func markSent(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", chat.ErrSentOnce, err)
}

// why: a count of replies opened to their end, holding no content, shows an operator which version served them: a
// 2.1 one only when every object in it passed its e2ee_mac.
var relayReplies = expvar.NewMap("e2ee_relay_replies")

func ended(seal Sealing, asked string, err error) error {
	if err != nil {
		return sentOnce(seal, err)
	}
	version, mode := "without_mac", "buffered"
	if _, ok := seal.(BoundSealing); ok {
		version = "mac_verified_2.1"
	}
	if asked == answerStream {
		mode = "streamed"
	}
	relayReplies.Add(version+"_"+mode, 1)
	return nil
}

func confirm(seal Sealing, resp *http.Response, asked string) error {
	if err := seal.Confirm(resp.Header.Get); err != nil {
		return err
	}
	if _, ok := seal.(BoundSealing); !ok {
		return nil
	}
	if got, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); got != asked {
		return fmt.Errorf("a request for %s was answered with %q", asked, got)
	}
	return nil
}

var errEventsEnded = errors.New("openaicompat: the terminal event")

type eventReader func(body io.Reader, each func(data []byte) (done bool, err error)) error

// why: E2EE 2.1 has the client fail a stream on any line but data and comments, which sse.Each would skip.
func eventsOf(seal Sealing) eventReader {
	if _, ok := seal.(BoundSealing); !ok {
		return func(body io.Reader, each func([]byte) (bool, error)) error {
			return sse.Each(body, maxEvent, sse.Refuse, each)
		}
	}
	return func(body io.Reader, each func([]byte) (bool, error)) error {
		err := sse.Frames(body, maxEvent, sse.Refuse, func(f sse.Frame) error {
			switch {
			case f.Opaque:
				return brokenSeal("the stream holds a line that is neither data nor a comment")
			case f.Data == nil:
				return nil
			}
			done, err := each(f.Data)
			if done && err == nil {
				return errEventsEnded
			}
			return err
		})
		switch {
		case err == nil:
			return sse.ErrTruncated
		case errors.Is(err, errEventsEnded):
			return nil
		}
		return err
	}
}
