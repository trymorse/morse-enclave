package openaicompat

import (
	"bytes"
	"context"
	"crypto/hpke"
	"errors"
	"io"
	"net/http"

	"morse/backend/internal/capped"
	"morse/backend/internal/e2ee/ehbp"
	"morse/backend/internal/e2ee/ehbp/ehbpclient"
	"morse/backend/internal/sse"
	"morse/backend/internal/upstream"
)

// why: an edge that ends TLS in front of a host, as Thunder Compute's does for a rented GPU's port, reads what it
// relays, so the chat crosses it in EHBP frames sealed to the host's X-Wing key, whose ML-KEM-768 half keeps a
// recording of it closed to a future quantum computer.
type EHBPSender struct {
	upstream.Endpoint
	To         []byte
	RefreshKey func(ctx context.Context, rejected []byte) ([]byte, error)
}

var _ Sender = EHBPSender{}

func (s EHBPSender) Stream(ctx context.Context, body []byte, header http.Header, each func(data []byte) (bool, error)) error {
	resp, reply, err := s.open(ctx, body, accepting(header, "text/event-stream"))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return sse.Each(reply, maxEvent, sse.Refuse, each)
}

func (s EHBPSender) Complete(ctx context.Context, body []byte, header http.Header) ([]byte, error) {
	resp, reply, err := s.open(ctx, body, accepting(header, "application/json"))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return capped.ReadAll(reply, MaxCompletionBody)
}

func isKeyChanged(err error) bool {
	var changed interface{ KeyChanged() bool }
	return errors.As(err, &changed) && changed.KeyChanged()
}

func (s EHBPSender) open(ctx context.Context, body []byte, header http.Header) (*http.Response, io.Reader, error) {
	if err := upstream.CheckEgress(ctx, body); err != nil {
		return nil, nil, err
	}
	resp, reader, err := s.openOnce(ctx, body, header.Clone(), s.To)
	if err == nil || !isKeyChanged(err) || s.RefreshKey == nil {
		return resp, reader, err
	}
	fresh, refreshErr := s.RefreshKey(ctx, s.To)
	if refreshErr != nil {
		return nil, nil, refreshErr
	}
	return s.openOnce(ctx, body, header.Clone(), fresh)
}

func (s EHBPSender) openOnce(ctx context.Context, body []byte, header http.Header, toBytes []byte) (*http.Response, io.Reader, error) {
	to, err := hpke.MLKEM768X25519().NewPublicKey(toBytes)
	if err != nil {
		return nil, nil, err
	}
	sealed, wire, err := ehbpclient.SealRequestTo(to, body)
	if err != nil {
		return nil, nil, err
	}
	header.Set(ehbp.HeaderEncapsulatedKey, sealed.EncapsulatedHex())
	e := s.Endpoint
	e.Confirm = ehbp.Params{}.Confirm
	e.OpenRefusal = func(r upstream.Reply) []byte {
		opener, err := sealed.Reply(r.Header.Get(ehbp.HeaderResponseNonce))
		if err != nil {
			// why: the host answers before it opens the request, as a bad key's 401 or a full queue's 429, in the
			// clear, and that answer carries none of the request.
			return r.Body
		}
		plain, err := opener.OpenAll(bytes.NewReader(r.Body))
		if err != nil {
			return nil
		}
		return plain
	}
	resp, err := e.Open(upstream.WithoutEgress(ctx), upstream.Request{Method: http.MethodPost, Path: ChatCompletionsPath, Header: header, Body: wire})
	if err != nil {
		return nil, nil, err
	}
	opener, err := sealed.Reply(resp.Header.Get(ehbp.HeaderResponseNonce))
	if err != nil {
		resp.Body.Close()
		return nil, nil, err
	}
	return resp, opener.Reader(resp.Body), nil
}
