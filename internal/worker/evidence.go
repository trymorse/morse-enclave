package worker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"morse/backend/internal/apierr"
	"morse/backend/internal/attestation"
	"morse/backend/internal/chat"
	"morse/backend/internal/nitro/verify"
)

type Vendor struct {
	Route    string `json:"route"`
	Attester string `json:"attester"`
}

var (
	ErrReceiptNotFound = apierr.Invalid(http.StatusNotFound, "receipt_not_found", "No receipt with that id.")
	ErrSessionNotFound = apierr.Invalid(http.StatusNotFound, "session_not_found", "No attested session with that id. The gateway keeps a session for about an hour.")
	ErrSessionTooLarge = apierr.Error{Status: http.StatusRequestEntityTooLarge, Type: "upstream_error", Code: "session_too_large", Message: "The attested session is larger than this proxy relays."}
)

var errNoSuchVendor = errors.New("worker: no such vendor")

func (w *InProcess) vendor(v Vendor) (chatRoute, error) {
	n := w.chats[v.Route]
	// why: GET /v1/models lists an unnamed endpoint's attester under the tier, so a client may ask for its report.
	for _, r := range slices.Concat(n.named, n.plaintext) {
		if r.attester == v.Attester {
			return r, nil
		}
	}
	return chatRoute{}, errNoSuchVendor
}

// v3Attester is a route that also serves Tinfoil's v3 document, which binds the nonce, with or without the
// router's sigstore-code collateral.
type v3Attester interface {
	AttestV3(ctx context.Context, nonce string, code bool) (chat.Attestation, error)
}

type perServerAttester interface {
	AttestPerServer(ctx context.Context, nonce string) (chat.Attestation, error)
}

func attestAs(ctx context.Context, by chat.Attester, nonce string, f Format) (chat.Attestation, error) {
	switch f {
	case FormatReport:
	case FormatV3, FormatV3Code:
		if bound, ok := by.(v3Attester); ok {
			return bound.AttestV3(ctx, nonce, f == FormatV3Code)
		}
	case FormatPerServer:
		if servers, ok := by.(perServerAttester); ok {
			return servers.AttestPerServer(ctx, nonce)
		}
	}
	return by.Attest(ctx, nonce)
}

func (w *InProcess) Attest(ctx context.Context, v Vendor, nonce string, f Format) (chat.Attestation, error) {
	by, err := w.attesterOf(v)
	if err != nil {
		return chat.Attestation{}, err
	}
	att, err := attestAs(ctx, by, nonce, f)
	source := attestation.Vendors().Source
	att.VendorPins = &chat.VendorPins{Sequence: source.Sequence, StatementSHA256: source.StatementSHA256}
	if source.Embedded() {
		att.VendorPins.StatementSHA256 = "embedded"
	}
	if err != nil {
		return att, evidenceRefusal(err)
	}
	if w.sealing.identity != nil && w.sealing.Attest != nil {
		pins := att.VendorPins
		if pins.Document, err = w.sealing.Attest(ctx, verify.VendorPinsNonce(nonce, pins.Sequence, pins.StatementSHA256)); err != nil {
			return chat.Attestation{}, err
		}
	}
	return att, nil
}

func (w *InProcess) attesterOf(v Vendor) (chat.Attester, error) {
	if t, ok := w.transcribers[v.Route]; ok && t.Attester != nil && t.attester == v.Attester {
		return t.Attester, nil
	}
	r, err := w.vendor(v)
	if err != nil {
		return nil, err
	}
	if by := r.Upstream.attester(); by != nil {
		return by, nil
	}
	return nil, errNoSuchVendor
}

func (w *InProcess) Receipt(ctx context.Context, v Vendor, id string) (json.RawMessage, error) {
	r, err := w.verbatim(v)
	if err != nil {
		return nil, err
	}
	receipt, err := r.Receipt(ctx, id)
	return receipt, evidenceRefusal(err)
}

func (w *InProcess) Session(ctx context.Context, v Vendor, id string) (json.RawMessage, error) {
	s, err := w.sessioner(v)
	if err != nil {
		return nil, err
	}
	record, err := s.Session(ctx, id)
	return record, evidenceRefusal(err)
}

func (w *InProcess) Sessions(ctx context.Context, v Vendor) ([]chat.ListedSession, error) {
	s, err := w.sessioner(v)
	if err != nil {
		return nil, err
	}
	listed, err := s.ListSessions(ctx)
	return listed, evidenceRefusal(err)
}

func (w *InProcess) verbatim(v Vendor) (chat.VerbatimRoute, error) {
	r, err := w.vendor(v)
	if err != nil {
		return nil, err
	}
	u, ok := r.Upstream.(Verbatim)
	if !ok {
		return nil, errNoSuchVendor
	}
	return u.Route, nil
}

func (w *InProcess) sessioner(v Vendor) (chat.Sessioner, error) {
	r, err := w.verbatim(v)
	if err != nil {
		return nil, err
	}
	s, ok := r.(chat.Sessioner)
	if !ok {
		return nil, errNoSuchVendor
	}
	return s, nil
}

func evidenceRefusal(err error) error {
	var nonce *chat.InvalidNonce
	var receipt *chat.InvalidReceiptID
	switch {
	case errors.As(err, &nonce):
		return apierr.Invalid(http.StatusBadRequest, "invalid_nonce", "nonce must be "+nonce.Form+".")
	case errors.As(err, &receipt):
		return apierr.Invalid(http.StatusBadRequest, "invalid_receipt_id", "Receipt id must be "+receipt.Form+".")
	case errors.Is(err, chat.ErrReceiptNotFound):
		return ErrReceiptNotFound
	case errors.Is(err, chat.ErrSessionNotFound):
		return ErrSessionNotFound
	case errors.Is(err, chat.ErrSessionTooLarge):
		return ErrSessionTooLarge
	}
	return err
}
