package openaicompat

import (
	"bytes"
	"context"
	"crypto/ecdh"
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
	resp, reply, err := s.open(ctx, body, accepting(header, "text/event-stream"), upstream.ArrivesInParts)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return sse.Each(reply, maxEvent, sse.Refuse, upstream.NotingReplyID(resp, each))
}

func (s EHBPSender) Complete(ctx context.Context, body []byte, header http.Header) ([]byte, error) {
	resp, reply, err := s.open(ctx, body, accepting(header, "application/json"), upstream.ArrivesWhole)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	read, err := capped.ReadAll(reply, MaxCompletionBody)
	upstream.NoteReplyID(resp, read)
	return read, err
}

func isKeyChanged(err error) bool {
	var changed interface{ KeyChanged() bool }
	return errors.As(err, &changed) && changed.KeyChanged()
}

type compressRequestKey struct{}

func withCompressRequest(ctx context.Context) context.Context {
	return context.WithValue(ctx, compressRequestKey{}, true)
}

func wantsCompressRequest(ctx context.Context) bool {
	v, _ := ctx.Value(compressRequestKey{}).(bool)
	return v
}

func withoutHeader(header http.Header, name string) http.Header {
	if header == nil || len(header.Values(name)) == 0 {
		return header
	}
	out := header.Clone()
	out.Del(name)
	return out
}

func prepareEHBPBody(ctx context.Context, body []byte, header http.Header) ([]byte, http.Header) {
	if !wantsCompressRequest(ctx) {
		return body, withoutHeader(header, ehbp.HeaderContentEncoding)
	}
	compressed, ok, err := ehbp.CompressPadded(body)
	if err != nil || !ok {
		return body, withoutHeader(header, ehbp.HeaderContentEncoding)
	}
	out := header.Clone()
	if out == nil {
		out = http.Header{}
	}
	out.Set(ehbp.HeaderContentEncoding, ehbp.EncodingGzip)
	return compressed, out
}

func (s EHBPSender) open(ctx context.Context, body []byte, header http.Header, arrival upstream.Arrival) (*http.Response, io.Reader, error) {
	if err := upstream.CheckEgress(ctx, body); err != nil {
		return nil, nil, err
	}
	header, toBytes, refreshed, err := s.maybePreAdmit(ctx, body, header)
	if err != nil {
		return nil, nil, err
	}
	payload, reqHeader := prepareEHBPBody(ctx, body, header)
	resp, reader, err := s.openOnce(ctx, payload, reqHeader.Clone(), toBytes, arrival)
	if err == nil || refreshed || !isKeyChanged(err) || s.RefreshKey == nil {
		return resp, reader, err
	}
	fresh, refreshErr := s.RefreshKey(ctx, toBytes)
	if refreshErr != nil {
		return nil, nil, refreshErr
	}
	retryHeader := reqHeader.Clone()
	retryHeader.Del(AdmitTicketHeader)
	return s.openOnce(ctx, payload, retryHeader, fresh, arrival)
}

func (s EHBPSender) maybePreAdmit(ctx context.Context, body []byte, header http.Header) (http.Header, []byte, bool, error) {
	if !wantsPreAdmit(ctx) {
		return header, s.To, false, nil
	}
	toBytes := s.To
	refreshed := false
	ticket, err := s.preAdmit(ctx, body, header, toBytes)
	if err != nil && isKeyChanged(err) && s.RefreshKey != nil {
		fresh, refreshErr := s.RefreshKey(ctx, toBytes)
		if refreshErr != nil {
			return nil, nil, true, refreshErr
		}
		toBytes, refreshed = fresh, true
		ticket, err = s.preAdmit(ctx, body, header, toBytes)
	}
	if err != nil {
		if shouldFallbackFromPreAdmit(err) {
			return header, toBytes, refreshed, nil
		}
		return nil, nil, refreshed, err
	}
	out := header.Clone()
	if out == nil {
		out = http.Header{}
	}
	out.Set(AdmitTicketHeader, ticket)
	return out, toBytes, refreshed, nil
}

func openSealedRefusal(sealed ehbpclient.Request) func(upstream.Reply) []byte {
	return func(r upstream.Reply) []byte {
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
}

func (s EHBPSender) openOnce(ctx context.Context, body []byte, header http.Header, toBytes []byte, arrival upstream.Arrival) (*http.Response, io.Reader, error) {
	to, err := parseEHBPKey(toBytes)
	if err != nil {
		return nil, nil, err
	}
	aad := ehbp.EncodingAAD(header.Get(ehbp.HeaderContentEncoding))
	sealed, wire, err := ehbpclient.SealRequestToWithAAD(to, body, aad)
	if err != nil {
		return nil, nil, err
	}
	header.Set(ehbp.HeaderEncapsulatedKey, sealed.EncapsulatedHex())
	e := s.Endpoint
	e.Confirm = ehbp.Params{}.Confirm
	e.OpenRefusal = openSealedRefusal(sealed)
	resp, err := e.Open(upstream.WithoutEgress(ctx), upstream.Request{Method: http.MethodPost, Path: ChatCompletionsPath, Header: header, Body: wire, Reply: arrival})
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

func parseEHBPKey(raw []byte) (hpke.PublicKey, error) {
	if len(raw) == ehbp.KeyLen {
		pub, err := ecdh.X25519().NewPublicKey(raw)
		if err != nil {
			return nil, err
		}
		return hpke.NewDHKEMPublicKey(pub)
	}
	return hpke.MLKEM768X25519().NewPublicKey(raw)
}
