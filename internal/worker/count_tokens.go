package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"

	"morse/backend/internal/apierr"
	"morse/backend/internal/billing/measure"
	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
	"morse/backend/internal/dialect/messages"
)

const TokenCountPattern = "POST /v1/messages/count_tokens"

type TokenCountAdmission struct {
	admitted
	Model      catalog.ModelID
	Candidates []catalog.EndpointID
}

func (TokenCountAdmission) kind() admissionKind { return admitsTokenCount }

type TokenCountGrant struct{}

func (TokenCountGrant) kind() grantKind { return grantsTokenCount }

type openedTokenCount struct {
	cuts
	request            *chat.Request
	counter            TokenCounter
	videoTokensPerClip int
	successor          string
	ultra1214Differs   bool
}

func (w *InProcess) openTokenCount(o Opening) (Admission, error) {
	protocol := protocolOf(o.Header.Get)
	if o.KeyCaller && protocol.scheme != nil {
		return nil, catalog.ErrKeyE2EE
	}
	raw, err := io.ReadAll(o.Body)
	if err != nil {
		return nil, contentRefusal(err)
	}
	decoded, err := w.decode(raw, protocol, messages.CountDialect)
	if err != nil {
		return nil, err
	}
	req, err := chat.ParseRequest(bytes.NewReader(decoded.Body))
	if err != nil {
		return nil, contentRefusal(err)
	}
	name, known := w.chatFor(req.Model, o.KeyCaller)
	if !known {
		return nil, apierr.ErrModelNotFound
	}
	want, err := floorOf(req)
	if err != nil {
		want = providerAsk{}
	}
	var successor string
	if next, moved := w.standIn(name, candidateOpenCtx{p: protocol, ask: askOf(protocol, o.KeyCaller, req), want: want, o: o}); moved {
		name, successor = next, string(next.model)
	}
	wantFloor := want.floor
	targetName, targetID, ultra1214Differs := w.ultra1214Target(name, max(o.KeyFloor, wantFloor), protocol.scheme != nil)
	if ultra1214Differs && o.Ultra1214Cutover {
		name = targetName
		successor = targetID
	}
	if o.KeyCaller {
		if name.sealedOnly() {
			return nil, catalog.ErrKeyE2EE
		}
		if wantFloor.Sealed() {
			return nil, catalog.FloorError{Floor: wantFloor, KeyCaller: true}
		}
		if o.KeyFloor.Sealed() {
			return nil, catalog.FloorError{Floor: o.KeyFloor, Key: true, KeyCaller: true}
		}
	}
	routes := slices.Concat(name.named, name.plaintext)
	oc := &openedTokenCount{
		cuts:               newCuts(),
		request:            req,
		videoTokensPerClip: maxVideoTokensPerClip(routes),
		successor:          successor,
		ultra1214Differs:   ultra1214Differs,
	}
	for _, r := range routes {
		if own, ok := r.Tokens.(ModelTokenizer); ok {
			oc.counter = own
			break
		}
	}
	return TokenCountAdmission{admitted: admitted{w.keep(o, oc)}, Model: name.model, Candidates: endpointsOf(routes)}, nil
}

func (o *openedTokenCount) cut(reason measure.Cut) { o.cuts.cut(reason, true) }

func (o *openedTokenCount) run(_ context.Context, _ *InProcess, _ Handle, g Grant, reply http.ResponseWriter) Measured {
	if _, ok := g.(TokenCountGrant); !ok {
		return unrunnable(reply)
	}
	counted, err := json.Marshal(struct {
		InputTokens int `json:"input_tokens"`
	}{o.inputTokens(o.cuts.run)})
	writeErr := err
	if err == nil {
		announceSuccessor(reply, o.successor)
		writeErr = writeJSONBody(newReplyWriter(reply), func(out io.Writer) error {
			_, err := out.Write(counted)
			return err
		})
	}
	end := endingOf(o.cuts.client, writeErr, nil)
	return Measured{Measurement: measure.Measurement{Outcome: end.outcome()}, Cut: end.cut(), Served: writeErr == nil}
}

func (o *openedTokenCount) inputTokens(ctx context.Context) int {
	attachments, attachmentBytes, err := o.request.Attachments()
	if err != nil {
		attachments, attachmentBytes = 0, 0
	}
	videoClips, _, videoErr := o.request.Videos()
	if videoErr != nil {
		videoClips = 0
	}
	other := max(attachments-videoClips, 0)
	videoPerClip := o.videoTokensPerClip
	if videoPerClip <= 0 {
		videoPerClip = measure.AttachmentTokens
	}
	mediaTokens := other*measure.AttachmentTokens + videoClips*videoPerClip
	estimate := measure.BytesEstimate(o.request.Size()-attachmentBytes) + mediaTokens
	if n, ok := o.tokenized(ctx); ok {
		return min(n+mediaTokens, estimate)
	}
	return estimate
}

func (o *openedTokenCount) tokenized(ctx context.Context) (int, bool) {
	texts, messages, ok := o.request.RenderedPromptTexts()
	if o.counter == nil || !ok {
		return 0, false
	}
	n := measure.TemplateTokensPerMessage * (messages + 2)
	for _, text := range texts {
		tokens, err := o.counter.Count(ctx, text)
		if err != nil {
			return 0, false
		}
		n += tokens
	}
	return n, true
}
