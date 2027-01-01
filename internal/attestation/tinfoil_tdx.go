package attestation

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/textproto"
	"net/url"
	"slices"
	"strings"
	"time"

	tdxabi "github.com/google/go-tdx-guest/abi"
	"github.com/google/go-tdx-guest/pcs"
	pb "github.com/google/go-tdx-guest/proto/tdx"
	tdxverify "github.com/google/go-tdx-guest/verify"

	"morse/backend/internal/aci"
	"morse/backend/internal/pinsig"
)

const (
	TinfoilTDXEvidence        = "https://tinfoil.sh/format/tdx-quote/v1"
	TinfoilIntelPCSCollateral = "https://tinfoil.sh/collateral/intel-pcs/v1"

	maxTDXQuoteLen       = 16 * 1024
	tdxMaxCollateralAge  = 7 * 24 * time.Hour
	tdxMinTCBEvalDataNum = 19
	tdxRouterShape       = "small_0d_new"
	tdxRegisterLen       = 48
	tdxPPIDLen           = 16
	pckCRLIssuerHeader   = "Sgx-Pck-Crl-Issuer-Chain"
	tcbInfoIssuerHeader  = "Tcb-Info-Issuer-Chain"
	qeIdentityIssuerHdr  = "Sgx-Enclave-Identity-Issuer-Chain"
)

// why: Morse's TDX floors stay in code so a signed platform update can raise them but never loosen them.
var (
	tdxQEVendorID   = mustHex("939a7233f79c4ca9940a0db3957f0607")
	tdxTDAttributes = mustHex("0000001000000000")
	tdxXFAM         = mustHex("e702060000000000")
	tdxMinTEETCBSVN = mustHex("03010200000000000000000000000000")
	tdxZeroRegister = make([]byte, tdxRegisterLen)
)

var ErrTDXFloor = errors.New("attestation: the TDX quote does not meet Morse's floor")

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

type TinfoilTDX struct {
	MRTD           string
	RTMR0          string
	RTMR1          string
	RTMR2          string
	TDAttributes   string
	TEETCBSVN      string
	EvalDataNumber int
	TCBStatus      TCBStatus
}

type intelPCSResponse struct {
	URL        string              `json:"url"`
	Headers    map[string][]string `json:"headers"`
	BodyBase64 string              `json:"body_base64"`
}

func (d TinfoilNonced) IntelPCS() ([]intelPCSResponse, bool, error) {
	i := slices.IndexFunc(d.Collateral, func(c TinfoilCollateral) bool { return c.Format == TinfoilIntelPCSCollateral })
	if i < 0 {
		return nil, false, nil
	}
	var data struct {
		Responses []intelPCSResponse `json:"responses"`
	}
	if err := json.Unmarshal(d.Collateral[i].Data, &data); err != nil {
		return nil, true, fmt.Errorf("%w: intel-pcs collateral: %w", ErrCollateral, err)
	}
	if len(data.Responses) == 0 {
		return nil, true, fmt.Errorf("%w: intel-pcs collateral carries no responses", ErrCollateral)
	}
	return data.Responses, true, nil
}

func (p Policy) HasCollateral() bool { return p.collateral != nil }

func (p Policy) FetchTDXIntelPCS(ctx context.Context, rawQuote []byte) (json.RawMessage, error) {
	if p.collateral == nil {
		return nil, nil
	}
	parsed, err := tdxabi.QuoteToProto(rawQuote)
	if err != nil {
		return nil, fmt.Errorf("%w: parsing TDX quote: %w", ErrQuote, err)
	}
	quote, ok := parsed.(*pb.QuoteV4)
	if !ok {
		return nil, fmt.Errorf("%w: TDX quote is %T, want QuoteV4", ErrQuote, parsed)
	}
	now := p.now()
	roots := p.roots
	if roots == nil {
		roots = intelRoot()
	}
	observer := &tdxCollateralObserver{inner: p.collateral.For(ctx), now: now, fromRelay: true, record: true}
	opts := &tdxverify.Options{
		TrustedRoots:          roots,
		GetCollateral:         true,
		CheckRevocations:      true,
		Getter:                observer,
		Now:                   &tdxverify.TimeSet{PckCertChain: now, TcbInfo: now, QeIdentity: now, PckCrl: now, RootCaCrl: now},
		DisableTcbStatusCheck: true,
	}
	if err := recoverTDXPanic(func() error { return tdxverify.TdxQuote(quote, opts) }); err != nil {
		if observer.lastFetchErr != nil {
			return nil, Outage{Err: fmt.Errorf("%w: %w", ErrCollateral, observer.lastFetchErr)}
		}
		return nil, fmt.Errorf("%w: %w", ErrQuote, err)
	}
	if len(observer.recorded) == 0 {
		return nil, fmt.Errorf("%w: relay returned no Intel PCS responses", ErrCollateral)
	}
	return json.Marshal(struct {
		Responses []intelPCSResponse `json:"responses"`
	}{Responses: observer.recorded})
}

func TinfoilTDXPPID(rawQuote []byte) (string, error) {
	quote, err := parseTDXQuoteV4(rawQuote)
	if err != nil {
		return "", err
	}
	return tdxQuotePPID(quote)
}

func tdxQuotePPID(quote *pb.QuoteV4) (string, error) {
	chain, err := tdxverify.ExtractChainFromQuote(quote)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrQuote, err)
	}
	ext, err := pcs.PckCertificateExtensions(chain.PCKCertificate)
	if err != nil {
		return "", fmt.Errorf("%w: PCK extensions: %w", ErrQuote, err)
	}
	ppid, err := hex.DecodeString(ext.PPID)
	if err != nil || len(ppid) != tdxPPIDLen {
		return "", fmt.Errorf("%w: PCK certificate carries malformed PPID %q", ErrQuote, ext.PPID)
	}
	return hex.EncodeToString(ppid), nil
}

func parseTDXQuoteV4(raw []byte) (*pb.QuoteV4, error) {
	if len(raw) > maxTDXQuoteLen {
		return nil, fmt.Errorf("%w: the quote is %d bytes, over %d", ErrQuote, len(raw), maxTDXQuoteLen)
	}
	var parsed any
	if err := recoverTDXPanic(func() (err error) {
		parsed, err = tdxabi.QuoteToProto(raw)
		return err
	}); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrQuote, err)
	}
	quote, ok := parsed.(*pb.QuoteV4)
	if !ok {
		return nil, fmt.Errorf("%w: %w: quote is %T, not a TDX quote v4", ErrQuote, ErrUnreadable, parsed)
	}
	header := quote.GetHeader()
	if !bytes.Equal(header.GetQeSvn(), []byte{0, 0}) || !bytes.Equal(header.GetPceSvn(), []byte{0, 0}) {
		return nil, fmt.Errorf("%w: TDX quote header carries non-zero reserved bytes", ErrQuote)
	}
	for _, b := range quote.GetExtraBytes() {
		if b != 0 {
			return nil, fmt.Errorf("%w: TDX quote carries non-zero bytes after the signed data", ErrQuote)
		}
	}
	return quote, nil
}

func recoverTDXPanic(fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("go-tdx-guest panicked: %v", r)
		}
	}()
	return fn()
}

func (p Policy) verifyTinfoilTDX(ctx context.Context, d TinfoilNonced, nonce Nonce, host string) (TinfoilReport, error) {
	rawQuote, err := base64.StdEncoding.DecodeString(d.CPUEvidence.ReportBase64)
	if err != nil || len(rawQuote) == 0 {
		return TinfoilReport{}, fmt.Errorf("%w: the TDX quote is not base64", ErrTinfoilNonced)
	}
	quote, err := parseTDXQuoteV4(rawQuote)
	if err != nil {
		return TinfoilReport{}, err
	}
	now := p.now()
	roots := p.roots
	if roots == nil {
		roots = intelRoot()
	}

	responses, hasPCS, err := d.IntelPCS()
	if err != nil {
		return TinfoilReport{}, err
	}
	var inner Collateral
	fromRelay := false
	if hasPCS {
		inner, err = newPCSReplay(responses)
		if err != nil {
			return TinfoilReport{}, err
		}
	} else if p.collateral != nil {
		inner = p.collateral.For(ctx)
		fromRelay = true
	} else {
		return TinfoilReport{}, fmt.Errorf("%w: no %s collateral and no collateral relay", ErrCollateral, TinfoilIntelPCSCollateral)
	}
	observer := &tdxCollateralObserver{inner: inner, now: now, fromRelay: fromRelay}

	opts := &tdxverify.Options{
		TrustedRoots:          roots,
		GetCollateral:         true,
		CheckRevocations:      true,
		Getter:                observer,
		Now:                   &tdxverify.TimeSet{PckCertChain: now, TcbInfo: now, QeIdentity: now, PckCrl: now, RootCaCrl: now},
		DisableTcbStatusCheck: false,
	}
	if err := recoverTDXPanic(func() error { return tdxverify.TdxQuote(quote, opts) }); err != nil {
		if observer.lastFetchErr != nil {
			if fromRelay {
				return TinfoilReport{}, Outage{Err: fmt.Errorf("%w: %w", ErrCollateral, observer.lastFetchErr)}
			}
			return TinfoilReport{}, fmt.Errorf("%w: %w", ErrCollateral, observer.lastFetchErr)
		}
		return TinfoilReport{}, fmt.Errorf("%w: %w", ErrQuote, err)
	}
	standing, err := platformTCB(quote, observer.bodies)
	if err != nil {
		return TinfoilReport{}, fmt.Errorf("%w: %w", ErrQuote, err)
	}
	if standing, err = requireUpToDate.judge(standing, nil); err != nil {
		return TinfoilReport{}, err
	}
	if err := observer.checkFreshness(now); err != nil {
		return TinfoilReport{}, fmt.Errorf("%w: %w", ErrQuote, err)
	}
	minEvalNum, err := observer.minEvalDataNumber()
	if err != nil {
		return TinfoilReport{}, fmt.Errorf("%w: %w", ErrQuote, err)
	}

	body := quote.GetTdQuoteBody()
	if err := refuseDebugTD(body.GetTdAttributes()); err != nil {
		return TinfoilReport{}, err
	}

	material, err := base64.StdEncoding.DecodeString(d.CryptoMaterial)
	if err != nil {
		return TinfoilReport{}, fmt.Errorf("%w: crypto_material is not base64", ErrTinfoilNonced)
	}
	device, err := base64.StdEncoding.DecodeString(d.DeviceEvidence)
	if err != nil {
		return TinfoilReport{}, fmt.Errorf("%w: device_evidence is not base64", ErrTinfoilNonced)
	}
	if want := tinfoilReportData(nonce, material, device); !bytes.Equal(body.GetReportData(), want[:]) {
		return TinfoilReport{}, fmt.Errorf("%w: %w: REPORT_DATA %x, want %x", ErrQuoteReportData, ErrTinfoilReportData, body.GetReportData(), want)
	}

	if err := refuseTDXFloor(quote, minEvalNum); err != nil {
		return TinfoilReport{}, err
	}

	ppid, err := tdxQuotePPID(quote)
	if err != nil {
		return TinfoilReport{}, err
	}
	notAfter, err := pckChainExpiry(quote)
	if err != nil {
		return TinfoilReport{}, fmt.Errorf("%w: %w", ErrQuote, err)
	}
	notAfter = earliestTime(notAfter, observer.expiresAt)

	platformUntil, err := p.checkTinfoilTDXPlatform(quote, ppid, minEvalNum, d)
	if err != nil {
		return TinfoilReport{}, err
	}
	notAfter = earliestTime(notAfter, platformUntil)

	keys, err := tinfoilKeys(material)
	if err != nil {
		return TinfoilReport{}, err
	}

	rtmrs := body.GetRtmrs()
	mrtd := hex.EncodeToString(body.GetMrTd())
	rtmr0 := hex.EncodeToString(rtmrs[0])
	rtmr1 := hex.EncodeToString(rtmrs[1])
	rtmr2 := hex.EncodeToString(rtmrs[2])
	return TinfoilReport{
		Host:        host,
		Measurement: rtmr1,
		TLS:         keys.tls,
		HPKE:        keys.hpke,
		HPKEPQ:      keys.hpkePQ,
		ChipID:      ppid,
		TDX: &TinfoilTDX{
			MRTD:           mrtd,
			RTMR0:          rtmr0,
			RTMR1:          rtmr1,
			RTMR2:          rtmr2,
			TDAttributes:   hex.EncodeToString(body.GetTdAttributes()),
			TEETCBSVN:      hex.EncodeToString(body.GetTeeTcbSvn()),
			EvalDataNumber: minEvalNum,
			TCBStatus:      standing.Status,
		},
		Endpoint:   Endpoint[aci.SPKI]{ID: host, NotAfter: notAfter, Keys: []aci.SPKI{keys.tls}},
		Provenance: ProveRouterRelease(d.Code()),
	}, nil
}

func refuseTDXFloor(quote *pb.QuoteV4, evalDataNumber int) error {
	header := quote.GetHeader()
	body := quote.GetTdQuoteBody()
	rtmrs := body.GetRtmrs()
	if len(rtmrs) != 4 {
		return fmt.Errorf("%w: quote carries %d RTMRs, want 4", ErrTDXFloor, len(rtmrs))
	}
	switch {
	case !bytes.Equal(header.GetQeVendorId(), tdxQEVendorID):
		return fmt.Errorf("%w: QE vendor %x is not Intel's %x", ErrTDXFloor, header.GetQeVendorId(), tdxQEVendorID)
	case !bytes.Equal(body.GetTdAttributes(), tdxTDAttributes):
		return fmt.Errorf("%w: td_attributes %x is not %x", ErrTDXFloor, body.GetTdAttributes(), tdxTDAttributes)
	case !bytes.Equal(body.GetXfam(), tdxXFAM):
		return fmt.Errorf("%w: xfam %x is not %x", ErrTDXFloor, body.GetXfam(), tdxXFAM)
	case !bytesAtLeast(body.GetTeeTcbSvn(), tdxMinTEETCBSVN):
		return fmt.Errorf("%w: tee_tcb_svn %x is under %x", ErrTDXFloor, body.GetTeeTcbSvn(), tdxMinTEETCBSVN)
	case evalDataNumber < tdxMinTCBEvalDataNum:
		return fmt.Errorf("%w: tcbEvaluationDataNumber %d is under %d", ErrTDXFloor, evalDataNumber, tdxMinTCBEvalDataNum)
	case !bytes.Equal(body.GetMrOwner(), tdxZeroRegister):
		return fmt.Errorf("%w: MR_OWNER is not zero", ErrTDXFloor)
	case !bytes.Equal(body.GetMrOwnerConfig(), tdxZeroRegister):
		return fmt.Errorf("%w: MR_OWNER_CONFIG is not zero", ErrTDXFloor)
	case !bytes.Equal(body.GetMrConfigId(), tdxZeroRegister):
		return fmt.Errorf("%w: MR_CONFIG_ID is not zero", ErrTDXFloor)
	case !bytes.Equal(rtmrs[3], tdxZeroRegister):
		return fmt.Errorf("%w: RTMR3 is not zero", ErrTDXFloor)
	}
	return nil
}

func bytesAtLeast(got, min []byte) bool {
	if len(got) != len(min) {
		return false
	}
	for i := range min {
		if got[i] < min[i] {
			return false
		}
	}
	return true
}

func (p Policy) checkTinfoilTDXPlatform(quote *pb.QuoteV4, ppid string, evalDataNumber int, d TinfoilNonced) (time.Time, error) {
	root, err := pinsig.PublicGood()
	if err != nil {
		return time.Time{}, err
	}
	list, err := d.VerifyPlatformList(root)
	if err != nil {
		return time.Time{}, err
	}
	until, err := d.verifyFreshness(list, root, p.now())
	if err != nil {
		return time.Time{}, err
	}
	rule, err := tdxClassRule(list.Statement, ppid)
	if err != nil {
		return time.Time{}, err
	}
	if err := rule.refuse(quote, evalDataNumber); err != nil {
		return time.Time{}, fmt.Errorf("%w: class %s of %s: %w", ErrTinfoilPlatform, rule.name, list.Tag, err)
	}
	return until, nil
}

// why: Intel PCS URLs may carry a tcbEvaluationDataNumber query parameter selecting an edition;
// stripping it lets a captured response answer go-tdx-guest's parameterless lookup.
func pcsCanonicalKey(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("parsing PCS URL %q: %w", rawURL, err)
	}
	q := u.Query()
	q.Del("tcbEvaluationDataNumber")
	u.RawQuery = q.Encode()
	return strings.ToLower(u.String()), nil
}

type pcsReplay struct {
	responses map[string]cachedCollateral
}

func newPCSReplay(responses []intelPCSResponse) (*pcsReplay, error) {
	m := make(map[string]cachedCollateral, len(responses))
	for i, r := range responses {
		key, err := pcsCanonicalKey(r.URL)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCollateral, err)
		}
		body, err := base64.StdEncoding.DecodeString(r.BodyBase64)
		if err != nil {
			return nil, fmt.Errorf("%w: intel-pcs response %d body is not base64", ErrCollateral, i)
		}
		headers := make(map[string][]string, len(r.Headers))
		for k, v := range r.Headers {
			headers[textproto.CanonicalMIMEHeaderKey(k)] = slices.Clone(v)
		}
		m[key] = cachedCollateral{header: headers, body: body}
	}
	return &pcsReplay{responses: m}, nil
}

func (r *pcsReplay) Get(requestURL string) (map[string][]string, []byte, error) {
	key, err := pcsCanonicalKey(requestURL)
	if err != nil {
		return nil, nil, err
	}
	resp, ok := r.responses[key]
	if !ok {
		return nil, nil, fmt.Errorf("intel-pcs collateral has no response for %s", requestURL)
	}
	return resp.header, slices.Clone(resp.body), nil
}

type tdxCollateralObserver struct {
	inner           Collateral
	now             time.Time
	fromRelay       bool
	record          bool
	recorded        []intelPCSResponse
	bodies          map[string][]byte
	lastFetchErr    error
	tcbEvalNum      *int
	qeEvalNum       *int
	tcbIssuedAt     *time.Time
	qeIssuedAt      *time.Time
	pckCRLIssuedAt  *time.Time
	rootCRLIssuedAt *time.Time
	expiresAt       time.Time
}

func (o *tdxCollateralObserver) Get(requestURL string) (map[string][]string, []byte, error) {
	headers, body, err := o.inner.Get(requestURL)
	o.lastFetchErr = nil
	if err != nil {
		o.lastFetchErr = fmt.Errorf("%s: %w", requestURL, err)
		return nil, nil, err
	}
	if o.bodies == nil {
		o.bodies = map[string][]byte{}
	}
	o.bodies[requestURL] = body
	if o.record {
		clonedHeaders := make(map[string][]string, len(headers))
		for k, v := range headers {
			clonedHeaders[k] = slices.Clone(v)
		}
		o.recorded = append(o.recorded, intelPCSResponse{
			URL:        requestURL,
			Headers:    clonedHeaders,
			BodyBase64: base64.StdEncoding.EncodeToString(body),
		})
	}

	u, err := url.Parse(requestURL)
	if err != nil {
		return headers, body, nil
	}
	var issuerHeader string
	switch {
	case strings.HasSuffix(u.Path, "/tcb"):
		if err := checkExactSignedKeys(body, "tcbInfo"); err != nil {
			return nil, nil, err
		}
		issuerHeader = tcbInfoIssuerHeader
		var resp struct {
			TcbInfo struct {
				TcbEvaluationDataNumber *int       `json:"tcbEvaluationDataNumber"`
				IssueDate               *time.Time `json:"issueDate"`
				NextUpdate              time.Time  `json:"nextUpdate"`
			} `json:"tcbInfo"`
		}
		if json.Unmarshal(body, &resp) == nil {
			o.tcbEvalNum = resp.TcbInfo.TcbEvaluationDataNumber
			o.tcbIssuedAt = resp.TcbInfo.IssueDate
			o.expiresAt = earliestTime(o.expiresAt, resp.TcbInfo.NextUpdate)
		}
	case strings.HasSuffix(u.Path, "/qe/identity"):
		if err := checkExactSignedKeys(body, "enclaveIdentity"); err != nil {
			return nil, nil, err
		}
		issuerHeader = qeIdentityIssuerHdr
		var resp struct {
			EnclaveIdentity struct {
				TcbEvaluationDataNumber *int       `json:"tcbEvaluationDataNumber"`
				IssueDate               *time.Time `json:"issueDate"`
				NextUpdate              time.Time  `json:"nextUpdate"`
			} `json:"enclaveIdentity"`
		}
		if json.Unmarshal(body, &resp) == nil {
			o.qeEvalNum = resp.EnclaveIdentity.TcbEvaluationDataNumber
			o.qeIssuedAt = resp.EnclaveIdentity.IssueDate
			o.expiresAt = earliestTime(o.expiresAt, resp.EnclaveIdentity.NextUpdate)
		}
	case strings.HasSuffix(u.Path, "/pckcrl"):
		issuerHeader = pckCRLIssuerHeader
		crl, err := x509.ParseRevocationList(body)
		if err != nil {
			return nil, nil, fmt.Errorf("parsing PCK CRL: %w", err)
		}
		if o.now.Before(crl.ThisUpdate) || o.now.After(crl.NextUpdate) {
			return nil, nil, fmt.Errorf("PCK CRL is outside its validity window")
		}
		issued := crl.ThisUpdate
		o.pckCRLIssuedAt = &issued
		o.expiresAt = earliestTime(o.expiresAt, crl.NextUpdate)
	default:
		if crl, err := x509.ParseRevocationList(body); err == nil {
			if o.now.Before(crl.ThisUpdate) || o.now.After(crl.NextUpdate) {
				return nil, nil, fmt.Errorf("root CA CRL is outside its validity window")
			}
			issued := crl.ThisUpdate
			o.rootCRLIssuedAt = &issued
			o.expiresAt = earliestTime(o.expiresAt, crl.NextUpdate)
		}
	}
	if issuerHeader != "" {
		if chain := headers[issuerHeader]; len(chain) == 1 {
			decoded, err := url.QueryUnescape(chain[0])
			if err != nil {
				return nil, nil, err
			}
			exp, err := pemChainExpiry([]byte(decoded))
			if err != nil {
				return nil, nil, err
			}
			o.expiresAt = earliestTime(o.expiresAt, exp)
		}
	}
	return headers, body, nil
}

func checkExactSignedKeys(body []byte, key string) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil {
		return fmt.Errorf("parsing %s response: %w", key, err)
	}
	_, hasKey := m[key]
	_, hasSig := m["signature"]
	if len(m) != 2 || !hasKey || !hasSig {
		return fmt.Errorf("%s response must contain only %q and \"signature\"", key, key)
	}
	return nil
}

func (o *tdxCollateralObserver) checkFreshness(now time.Time) error {
	floor := now.Add(-tdxMaxCollateralAge)
	for _, piece := range []struct {
		name string
		at   *time.Time
	}{
		{"TCB info", o.tcbIssuedAt},
		{"QE identity", o.qeIssuedAt},
		{"PCK CRL", o.pckCRLIssuedAt},
	} {
		if piece.at == nil {
			return fmt.Errorf("%s issue time was not observed", piece.name)
		}
		if now.Before(*piece.at) {
			return fmt.Errorf("%s is not yet valid (issued %s)", piece.name, piece.at.UTC().Format(time.RFC3339))
		}
		if piece.at.Before(floor) {
			return fmt.Errorf("stale collateral: %s issued %s, over 7 days ago", piece.name, piece.at.UTC().Format(time.RFC3339))
		}
	}
	return nil
}

func (o *tdxCollateralObserver) minEvalDataNumber() (int, error) {
	if o.tcbEvalNum == nil || o.qeEvalNum == nil {
		return 0, errors.New("collateral tcbEvaluationDataNumber was not observed")
	}
	return min(*o.tcbEvalNum, *o.qeEvalNum), nil
}

func pckChainExpiry(quote *pb.QuoteV4) (time.Time, error) {
	raw := quote.GetSignedData().GetCertificationData().GetQeReportCertificationData().GetPckCertificateChainData().GetPckCertChain()
	return pemChainExpiry(raw)
}

func pemChainExpiry(chain []byte) (time.Time, error) {
	var exp time.Time
	chain = bytes.TrimSuffix(chain, []byte{0})
	for len(bytes.TrimSpace(chain)) > 0 {
		block, rest := pem.Decode(chain)
		if block == nil || block.Type != "CERTIFICATE" {
			return time.Time{}, errors.New("certificate chain is not PEM")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return time.Time{}, err
		}
		exp = earliestTime(exp, cert.NotAfter)
		chain = rest
	}
	return exp, nil
}

func earliestTime(a, b time.Time) time.Time {
	switch {
	case a.IsZero():
		return b
	case b.IsZero():
		return a
	case b.Before(a):
		return b
	default:
		return a
	}
}
