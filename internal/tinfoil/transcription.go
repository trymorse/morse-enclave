package tinfoil

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"

	"morse/backend/internal/apierr"
	"morse/backend/internal/capped"
	"morse/backend/internal/chat"
	"morse/backend/internal/e2ee/ehbp"
	"morse/backend/internal/plans/limits"
	"morse/backend/internal/upstream"
)

const (
	transcriptionsPath = "/v1/audio/transcriptions"
	maxTranscript      = 1 << 20
)

var _ chat.SealedTranscriber = (*Route)(nil)

// why: Tinfoil's router takes an audio model from inside the seal, so only the usage it counts says which model ran.
func (r *Route) TranscribeSealed(ctx context.Context, contentType string, body []byte, sealed chat.E2EE) (chat.Relayed, []byte, error) {
	if !r.gate.Ready() {
		return chat.Relayed{}, nil, apierr.ErrUnattested
	}
	header := http.Header{
		"Accept":                {"application/json"},
		"Content-Type":          {contentType},
		ehbp.HeaderModel:        {r.model},
		ehbp.HeaderRequestUsage: {"true"},
	}
	sealed.Forward(header.Set)
	resp, err := r.open(ctx, transcriptionsPath, header, body)
	if errors.Is(err, errKeyStale) {
		r.gate.Wake()
	}
	if err != nil {
		return chat.Relayed{}, nil, err
	}
	defer resp.Body.Close()
	if err := sealed.Confirm(resp.Header.Get); err != nil {
		return chat.Relayed{}, nil, err
	}
	reply, err := capped.ReadAll(resp.Body, maxTranscript)
	if err != nil {
		return chat.Relayed{}, nil, fmt.Errorf("tinfoil: reading a sealed transcript: %w", err)
	}
	if err := checkSealedWhole(reply); err != nil {
		return chat.Relayed{}, nil, err
	}
	if model := countedModel(resp); model != r.model {
		return chat.Relayed{}, nil, fmt.Errorf("%w: the router counted the model %q", upstream.ErrMalformed, model)
	}
	return chat.Relayed{
		ContentType: resp.Header.Get("Content-Type"),
		Headers:     []chat.Header{{Name: ehbp.HeaderResponseNonce, Value: resp.Header.Get(ehbp.HeaderResponseNonce)}},
	}, reply, nil
}

func checkSealedWhole(reply []byte) error {
	frames, err := ehbp.Frames(bytes.NewReader(reply), ehbp.MaxFrame, func([]byte) error { return nil })
	if err == nil && frames == 0 {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return fmt.Errorf("%w: %w", upstream.ErrMalformed, err)
	}
	return nil
}

var TranscriptionLimit = limits.SharedLimit{Subject: "tinfoil/transcription", RPM: 300}
