package worker

import (
	"context"
	"io"

	"morse/backend/internal/apierr"
	"morse/backend/internal/speech"
)

func (w *InProcess) openSpeech(o Opening) (Admission, error) {
	req, err := speech.ParseRequest(o.Body)
	if err != nil {
		return nil, contentRefusal(err)
	}
	var successor string
	req.Model, successor = answering(w, o, w.speakers, req.Model)
	vendor, known := w.speakers[req.Model]
	if !known {
		return nil, apierr.ErrModelNotFound
	}
	if err := refuseProtocol(nil, protocolOf(o.Header.Get)); err != nil {
		return nil, err
	}
	oc := &openedCall{cuts: newCuts(), endpoint: w.endpoints[req.Model], contentType: speech.ContentType, headers: successorHeaders(successor), call: func(ctx context.Context) (func(io.Writer) error, error) {
		audio, err := vendor.Speak(ctx, req)
		if err != nil {
			return nil, err
		}
		return w.markSpeech(req.Model, audio).Write, nil
	}}
	return CallAdmission{admitted: admitted{w.keep(o, oc)}, Route: req.Model}, nil
}
