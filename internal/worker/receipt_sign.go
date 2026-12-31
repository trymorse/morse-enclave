package worker

import (
	"cmp"
	"encoding/json"
	"strings"

	"morse/backend/internal/apierr"
	"morse/backend/internal/attestation"
	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
	"morse/backend/internal/morsereceipt"
	"morse/backend/internal/upstream"
)

const transportPlain = "plain"

func receiptRequestMeta(o Opening) (transport, nonce string) {
	transport = transportPlain
	if o.cek != nil {
		transport = "sealed"
	} else if o.direct != nil {
		transport = "direct"
	}
	nonce = o.receiptNonce
	if nonce == "" {
		nonce = morsereceipt.SanitizeNonce(o.Header.Get(morsereceipt.HeaderReceiptNonce))
	}
	return transport, nonce
}

func (o *openedChat) signReceipt(w *InProcess, receiptID string, end legEnd, rw *replyWriter) (json.RawMessage, error) {
	a, got := end.a, end.got
	routesSHA := w.routesDigest
	if routesSHA == "" && w.routesData != nil {
		if rd := w.routesData(); rd != nil {
			routesSHA = cmp.Or(rd.FileSHA256, rd.BootSHA256)
		}
	}
	vendorSource := attestation.Vendors().Source

	var tlsSPKI string
	if end.leg != nil {
		if p := end.leg.tlsSPKI.Load(); p != nil {
			tlsSPKI = *p
		}
	}
	var vendorReceiptID string
	if end.rw != nil {
		vendorReceiptID = end.rw.Header().Get(chat.HeaderReceiptID)
	}

	var usage *morsereceipt.UsageInfo
	if got.reported != (chat.Usage{}) {
		u := got.reported.Normalized()
		usage = &morsereceipt.UsageInfo{
			PromptTokens:     u.PromptTokens,
			CompletionTokens: u.CompletionTokens,
			ReasoningTokens:  u.ReasoningTokens,
		}
	}

	r := morsereceipt.Receipt{
		ReceiptID: receiptID,
		IssuedAt:  w.now().Unix(),
		Enclave: morsereceipt.EnclaveInfo{
			PCR0:               w.sealing.cachedPCR0(),
			RoutesSHA256:       routesSHA,
			VendorPinsSequence: vendorSource.Sequence,
			VendorPinsSHA256:   vendorSource.StatementSHA256,
		},
		Request: morsereceipt.RequestInfo{
			Dialect:    dialectName(o.reqPath),
			Method:     o.reqMethod,
			Path:       o.reqPath,
			BodySHA256: o.reqBodySHA256(),
			Nonce:      o.reqNonce,
			Transport:  o.reqTransport,
		},
		Route: morsereceipt.RouteInfo{
			Model:     string(a.route.model),
			Tier:      a.route.tier.String(),
			Provider:  providerOfEndpoint(string(a.route.endpoint)),
			Endpoint:  string(a.route.endpoint),
			Retention: receiptRetention(a.route.retention),
			Framing:   framingName(o),
		},
		PrivacyVeil: morsereceipt.VeilInfo{
			Applied:        o.veilMeasure != nil && o.veilMeasure.Failed == VeilOK,
			EntitiesMasked: o.veilEntities,
		},
		Upstream: &morsereceipt.UpstreamInfo{
			Attester:        a.route.attester,
			Transport:       upstreamTransportOf(a.route),
			TLSSPKISHA256:   tlsSPKI,
			VendorReceiptID: vendorReceiptID,
		},
		Response: morsereceipt.ResponseInfo{
			Status:       rw.statusCode(),
			Stream:       o.call.Stream,
			BodySHA256:   rw.bodySHA256(),
			FinishReason: receiptFinishReason(got.finish),
			Usage:        usage,
		},
	}
	return w.sealing.ReceiptSigner.Sign(r)
}

// why: Retention is a uint8 enum whose zero value formats as "catalog.Retention(0)", so unset routes omit
// the field while named values sign the catalog's name rather than string(r)'s control character.
func receiptRetention(r catalog.Retention) string {
	switch r {
	case catalog.RetentionVendor, catalog.RetentionZDR:
		return r.String()
	}
	return ""
}

// why: the API reply's finish_reason is null when a reply has no finish, so the receipt leaves the field out
// rather than signing the enum's "none". string(got.finish) would sign the byte as a control character.
func receiptFinishReason(f chat.Finish) string {
	if f == chat.FinishNone {
		return ""
	}
	return f.String()
}

func dialectName(path string) string {
	switch path {
	case "/v1/messages":
		return "anthropic_messages"
	case "/v1/responses":
		return "openai_responses"
	default:
		return "chat_completions"
	}
}

func framingName(o *openedChat) string {
	switch {
	case o.launch != nil:
		return "launch"
	case o.own != nil:
		return "own"
	case o.writing != nil:
		return "writing"
	default:
		return "none"
	}
}

func providerOfEndpoint(endpoint string) string {
	if p, _, ok := strings.Cut(endpoint, "/"); ok {
		return p
	}
	return ""
}

func upstreamTransportOf(r chatRoute) string {
	switch {
	case r.tier.Sealed():
		return "e2ee_verbatim"
	case r.onBehalf:
		return "e2ee_on_behalf"
	case r.tier.Attested():
		return "attested_pinned_tls"
	default:
		return "tls"
	}
}

// why: the relay reads the worker's log, and a sealed or direct reply hides from it that a vendor declined the prompt.
func (o *openedChat) tellsDeclined(refused upstream.Refused) bool {
	return refused.Sentence == apierr.RefusalSentenceMatched && o.reqTransport == transportPlain
}
