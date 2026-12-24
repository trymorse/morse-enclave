package worker

import (
	"context"
	"io"

	"morse/backend/internal/apierr"
	"morse/backend/internal/audio"
	"morse/backend/internal/chat"
)

type transcriber struct {
	Transcription
	attester string
}

func (w *InProcess) openTranscription(o Opening) (Admission, error) {
	p := protocolOf(o.Header.Get)
	if p.scheme != nil && p.scheme.SealsBody {
		return w.openSealedTranscription(o, p)
	}
	req, err := audio.ParseRequest(o.Header.Get("Content-Type"), o.Body)
	if err != nil {
		return nil, contentRefusal(err)
	}
	var successor string
	req.Model, successor = answering(w, o, w.transcribers, req.Model)
	vendor, known := w.transcribers[req.Model]
	if !known {
		return nil, apierr.ErrModelNotFound
	}
	if err := refuseProtocol(vendor.speaks(), p); err != nil {
		return nil, err
	}
	oc := &openedCall{cuts: newCuts(), endpoint: w.endpoints[req.Model], headers: successorHeaders(successor), call: func(ctx context.Context) (func(io.Writer) error, error) {
		transcript, err := vendor.Transcribe(ctx, req)
		return func(w io.Writer) error { return audio.WriteTranscript(w, transcript) }, err
	}}
	return CallAdmission{admitted: admitted{w.keep(o, oc)}, Route: req.Model}, nil
}

func (w *InProcess) openSealedTranscription(o Opening, p protocol) (Admission, error) {
	if p.err != nil {
		return nil, protocolRefusal(p.err)
	}
	params := p.params.(chat.BodySealed)
	model := params.SealedModel()
	vendor, known := w.transcribers[model]
	if !known {
		return nil, apierr.ErrModelNotFound
	}
	if err := refuseProtocol(vendor.speaks(), p); err != nil {
		return nil, err
	}
	contentType, err := audio.SealedContentType(o.Header.Get("Content-Type"))
	if err != nil {
		return nil, contentRefusal(err)
	}
	body, err := audio.ReadSealed(o.Body)
	if err != nil {
		return nil, contentRefusal(err)
	}
	oc := &openedCall{cuts: newCuts(), endpoint: w.endpoints[model]}
	oc.call = func(ctx context.Context) (func(io.Writer) error, error) {
		relayed, reply, err := vendor.Sealed.TranscribeSealed(ctx, contentType, body, p.params)
		oc.contentType, oc.headers = relayed.ContentType, relayed.Headers
		return func(w io.Writer) error {
			_, err := w.Write(reply)
			return err
		}, err
	}
	return CallAdmission{admitted: admitted{w.keep(o, oc)}, Route: model}, nil
}

func (t transcriber) speaks() *chat.Scheme {
	if t.Sealed == nil {
		return nil
	}
	return t.Sealed.Speaks()
}
