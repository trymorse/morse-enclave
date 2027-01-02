package openaicompat

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"maps"
	"net/http"
	"reflect"
	"slices"

	"morse/backend/internal/aci"
	"morse/backend/internal/apierr"
	"morse/backend/internal/capped"
	"morse/backend/internal/chat"
	"morse/backend/internal/completions"
	"morse/backend/internal/sse"
	"morse/backend/internal/upstream"
)

type Relay struct {
	upstream.Endpoint
	Model string
	Force map[string]json.RawMessage
	// Admits widens a forced field to every value its func accepts, beside the forced one.
	Admits  map[string]func(json.RawMessage) bool
	Receipt Receipt
	Proves  Prover
}

type Prover func(ctx context.Context, read Read) (json.RawMessage, error)

type Read struct {
	ReceiptID, ReplyID string
	Hash               aci.Hash
}

var _ chat.Relayer = (*Relay)(nil)

// A Receipt names a reply's receipt headers once it can. The relay asks it with the upstream's response
// headers and each frame's event, nil for a frame of comments, and begins the reply on the first answer that
// is named, writing what it held before.
type Receipt func(upstream http.Header, event []byte) (headers []chat.Header, named bool)

// ReceiptHeaders relays the response headers it names, so the reply begins on its first frame.
func ReceiptHeaders(names ...string) Receipt {
	return func(upstream http.Header, _ []byte) ([]chat.Header, bool) {
		var out []chat.Header
		for _, name := range names {
			if value := upstream.Get(name); value != "" {
				out = append(out, chat.Header{Name: name, Value: value})
			}
		}
		return out, true
	}
}

// ReceiptFromReplyID names the receipt by the first event's id, so the reply begins on its first event.
func ReceiptFromReplyID(_ http.Header, event []byte) ([]chat.Header, bool) {
	if event == nil {
		return nil, false
	}
	if id := replyID(event); id != "" {
		return []chat.Header{{Name: chat.HeaderReceiptID, Value: id}}, true
	}
	return nil, true
}

func (r *Relay) Check(req *chat.Request) error {
	want := pinned(r.Model, r.Force)
	if req.Stream {
		want["stream_options"] = verbatimStreamOptions(req)
	}
	for _, name := range slices.Sorted(maps.Keys(want)) {
		got, ok := req.Field(name)
		if admits := r.Admits[name]; ok && admits != nil && admits(got) {
			continue
		}
		if !ok || !jsonEqual(got, want[name]) {
			return &chat.Mismatch{Field: name, Want: want[name]}
		}
	}
	if _, sent := req.Field("provider"); sent && want["provider"] == nil {
		return &chat.Mismatch{Field: "provider"}
	}
	return nil
}

func verbatimStreamOptions(req *chat.Request) json.RawMessage {
	var opts map[string]json.RawMessage
	if raw, ok := req.Field("stream_options"); ok {
		json.Unmarshal(raw, &opts)
	}
	if opts == nil {
		opts = map[string]json.RawMessage{}
	}
	opts["include_usage"] = json.RawMessage("true")
	delete(opts, "include_obfuscation")
	out, _ := json.Marshal(opts)
	return out
}

func jsonEqual(a, b json.RawMessage) bool {
	var x, y any
	return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && reflect.DeepEqual(x, y)
}

func (r *Relay) Relay(ctx context.Context, c chat.Call, sealed chat.E2EE, begin func(chat.Relayed) io.Writer) (chat.Replied, error) {
	accept := "application/json"
	if c.Stream {
		accept = "text/event-stream"
	}
	header := http.Header{"Accept": {accept}}
	sealed.Forward(header.Set)
	if env, ok := sealed.(chat.Enveloped); ok {
		ctx = upstream.WithOutputLimit(ctx, env.OutputLimit())
	}
	resp, err := r.Open(ctx, upstream.Request{Method: http.MethodPost, Path: ChatCompletionsPath, Header: header, Body: c.Verbatim(), Reply: upstream.Arrival(!c.Stream)})
	if err != nil {
		return chat.Replied{}, err
	}
	defer resp.Body.Close()
	if err := sealed.Confirm(resp.Header.Get); err != nil {
		return chat.Replied{}, err
	}
	read := sha256.New()
	body := io.TeeReader(resp.Body, read)
	head := chat.Relayed{ContentType: resp.Header.Get("Content-Type")}
	var w io.Writer
	var held []byte
	write := func(frame, event []byte) error {
		if w == nil {
			headers, named := r.Receipt(resp.Header, event)
			if !named {
				if held = append(held, frame...); len(held) > maxEvent {
					return sse.ErrTooLarge
				}
				return nil
			}
			head.Headers = headers
			w = begin(head)
			frame = append(held, frame...)
		}
		_, err := w.Write(frame)
		return err
	}
	g := gate{sealed: sealed, stream: c.Stream}
	if !c.Stream {
		body, err := capped.ReadAll(body, MaxCompletionBody)
		if err != nil {
			return chat.Replied{Usage: usageOfCut(body, parseUsage)}, err
		}
		upstream.NoteReplyID(resp, body)
		if !g.passes(body) {
			return chat.Replied{}, chat.ErrUnsealedReply
		}
		var peek usagePeek
		json.Unmarshal(body, &peek)
		var usage chat.Usage
		if peek.Usage != nil {
			usage = peek.Usage.Domain()
		}
		if err := checkWholeReply(claimedLimit(sealed), usage); err != nil {
			return chat.Replied{Usage: usage, UnknownFields: g.unknown}, err
		}
		if err := cmp.Or(write(body, body), errorAlone(body)); err != nil {
			return chat.Replied{Usage: usage, UnknownFields: g.unknown}, err
		}
		return chat.Replied{Usage: usage, UnknownFields: g.unknown, Prove: r.proof(resp.Header, peek.ID, read)}, nil
	}
	tap := usageTap{claimed: claimedLimit(sealed)}
	err = relayGated(body, &g, write, &tap)
	upstream.NoteNamedReply(resp, tap.id)
	var prove func(context.Context) (chat.ProvenReceipt, error)
	if err == nil {
		prove = r.proof(resp.Header, tap.id, read)
	}
	return chat.Replied{Usage: tap.last, Events: tap.events, UnknownFields: g.unknown, Prove: prove}, err
}

func (r *Relay) proof(header http.Header, replyID string, body hash.Hash) func(context.Context) (chat.ProvenReceipt, error) {
	if r.Proves == nil {
		return nil
	}
	read := Read{ReceiptID: header.Get(chat.HeaderReceiptID), ReplyID: replyID, Hash: aci.Hash(body.Sum(nil))}
	return func(ctx context.Context) (chat.ProvenReceipt, error) {
		raw, err := r.Proves(ctx, read)
		return chat.ProvenReceipt{ID: read.ReceiptID, Raw: raw}, err
	}
}

func replyID(event []byte) string {
	var reply struct{ ID string }
	json.Unmarshal(event, &reply)
	return reply.ID
}

type usagePeek struct {
	ID    string             `json:"id"`
	Usage *completions.Usage `json:"usage"`
}

type usageTap struct {
	id      string
	last    chat.Usage
	events  int
	claimed int
	said    bool
	failed  error
}

func (t *usageTap) hear(data []byte) {
	if t.said {
		return
	}
	t.said = says(data)
	if r, ok := parseReply(data); ok && t.failed == nil {
		if event, failed := r.errorObject(); failed {
			t.failed = nothingSaid(chat.ErrorChunkOf(event))
		}
	}
}

func (t *usageTap) failedUnsaid() error {
	if t.said {
		return nil
	}
	return t.failed
}

func errorAlone(body []byte) error {
	r, ok := parseReply(body)
	if !ok || !r.holdsOnlyAnError() {
		return nil
	}
	event, _ := r.errorObject()
	return nothingSaid(chat.ErrorChunkOf(event))
}

// why: NEAR holds a version 4 reply to the limit sealed in the chat, and the balance was held for the one beside it. A
// client that names a smaller one there would run past what it can pay.
var errPastClaimedLimit = apierr.Invalid(http.StatusBadRequest, "e2ee_output_limit_refused", "The reply ran past the output limit the request names beside its sealed chat, so the proxy ended it. Name the sealed chat's own max_tokens there.")

// why: a whole version 4 reply is one opaque ciphertext, so without a completion count the proxy cannot verify it stayed
// within the claimed limit or bill its output beyond the untrusted header.
var errMissingWholeUsage = errors.New("openaicompat: version 4 whole reply omitted completion usage")

// why: without a count in the reply only its events show how long it is, and one token can come as more than one event
// (a tool call's name, then its arguments), so an honest reply is never near twice its limit.
const (
	eventsPerToken = 2
	extraEvents    = 64
)

func claimedLimit(sealed chat.E2EE) int {
	if e, ok := sealed.(chat.Enveloped); ok {
		return e.OutputLimit()
	}
	return 0
}

func checkWholeReply(claimed int, usage chat.Usage) error {
	if claimed == 0 {
		return nil
	}
	if usage.CompletionTokens <= 0 {
		return errMissingWholeUsage
	}
	if usage.CompletionTokens > claimed+extraEvents {
		return errPastClaimedLimit
	}
	return nil
}

func (t *usageTap) checkNext() error {
	if t.claimed == 0 || t.last.CompletionTokens <= t.claimed+extraEvents && t.events+1 <= eventsPerToken*t.claimed+extraEvents {
		return nil
	}
	return errPastClaimedLimit
}

func (t *usageTap) observe(data []byte) (done bool, err error) {
	if isDone(data) {
		return true, nil
	}
	var peek usagePeek
	if json.Unmarshal(data, &peek) == nil {
		if t.id == "" {
			t.id = peek.ID
		}
		if peek.Usage != nil {
			t.last = peek.Usage.Domain()
		}
	}
	t.hear(data)
	return false, t.checkNext()
}
