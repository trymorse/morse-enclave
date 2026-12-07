package tinfoil

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"morse/backend/internal/attestation"
	"morse/backend/internal/upstream"
)

const (
	// why: Tinfoil's unversioned endpoint answers its legacy v2 document to a request without a nonce;
	// /v3 only ever answers v3 (tinfoilsh/cvmimage tinfoil/cmd/shim/api.go).
	attestationPath = "/.well-known/tinfoil-attestation/v3"
	maxWellKnown    = 256 << 10
	// why: Tinfoil's shim names the format it served in this reply header (tinfoilsh/cvmimage api.go).
	formatHeader = "Tinfoil-Pt"
)

func wellKnown(baseURL string, client *http.Client) upstream.Endpoint {
	e := upstream.Objects(baseURL, "", client)
	e.Confirm = func(get func(string) string) error {
		if served := get(formatHeader); served != "" && !strings.EqualFold(served, attestation.TinfoilNoncedFormat) {
			return fmt.Errorf("%w: %s names format %q", attestation.ErrUnreadable, formatHeader, served)
		}
		return nil
	}
	return e
}

type Gateway struct {
	host   string
	router upstream.Endpoint
	pcs    func(context.Context, []byte) (json.RawMessage, error)
}

func NewGateway(baseURL, host string, client *http.Client) Gateway {
	return Gateway{host: host, router: wellKnown(baseURL, client)}
}

func (g Gateway) WithIntelPCS(p attestation.Policy) Gateway {
	if p.HasCollateral() {
		g.pcs = p.FetchTDXIntelPCS
	}
	return g
}

func (g Gateway) Nonced(ctx context.Context, nonce string) ([]byte, error) {
	return nonced(ctx, g.router, g.host, nonce, attestation.TinfoilCollateral.Relayed, g.pcs)
}

// nonced fetches the router's v3 document for nonce and keeps the collateral keep admits.
func nonced(ctx context.Context, router upstream.Endpoint, host, nonce string, keep func(attestation.TinfoilCollateral) bool, pcs func(context.Context, []byte) (json.RawMessage, error)) ([]byte, error) {
	var d attestation.TinfoilNonced
	if err := object(ctx, router, attestationPath+"?nonce="+nonce, &d); err != nil {
		return nil, err
	}
	if d.Format != attestation.TinfoilNoncedFormat || d.Challenge.Nonce != nonce {
		return nil, fmt.Errorf("%w: the router answered format %q for nonce %q", attestation.ErrTinfoilNonced, d.Format, d.Challenge.Nonce)
	}
	d.Host = host
	// why: a Turin or TDX document keeps the signed platform list and witness its judge reads;
	// a TDX document carries Intel PCS collateral instead of an AMD VCEK.
	turin, tdx := d.Turin(), d.TDX()
	d.Collateral = slices.DeleteFunc(d.Collateral, func(c attestation.TinfoilCollateral) bool {
		return !keep(c) && !((turin || tdx) && c.Platform()) && !(tdx && c.IntelCollateral())
	})
	if tdx && pcs != nil && !slices.ContainsFunc(d.Collateral, attestation.TinfoilCollateral.IntelCollateral) {
		rawQuote, err := base64.StdEncoding.DecodeString(d.CPUEvidence.ReportBase64)
		if err != nil {
			return nil, fmt.Errorf("%w: TDX quote is not base64", attestation.ErrTinfoilNonced)
		}
		data, err := pcs(ctx, rawQuote)
		if err != nil {
			return nil, err
		}
		if len(data) > 0 {
			d.Collateral = append(d.Collateral, attestation.TinfoilCollateral{
				ID:     "intel-pcs",
				Role:   "endorsement",
				Format: attestation.TinfoilIntelPCSCollateral,
				Data:   data,
			})
		}
	}
	return json.Marshal(d)
}

func object(ctx context.Context, router upstream.Endpoint, path string, into any) error {
	raw, err := router.Object(ctx, path, maxWellKnown)
	if err != nil {
		return fmt.Errorf("tinfoil: %s: %w", path, err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return fmt.Errorf("tinfoil: %s: %w", path, err)
	}
	return nil
}
