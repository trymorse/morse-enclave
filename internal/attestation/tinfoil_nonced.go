package attestation

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/google/go-sev-guest/abi"

	"morse/backend/internal/aci"
	"morse/backend/internal/e2ee/ehbp"
)

const (
	TinfoilNoncedFormat      = "https://tinfoil.sh/predicate/attestation/v3"
	tinfoilReportDataV1      = "https://tinfoil.sh/report-data/v1"
	tinfoilSNPEvidence       = "https://tinfoil.sh/format/sev-snp-report/v1"
	tinfoilCryptoMaterialV1  = "https://tinfoil.sh/crypto-material/v1"
	tinfoilSPKIFingerprint   = "https://tinfoil.sh/key/spki-fp-sha256/v1"
	tinfoilX25519HPKE        = "https://tinfoil.sh/key/x25519-hpke/v1"
	tinfoilMLKEM768X25519Key = "https://tinfoil.sh/key/mlkem768-x25519-hpke/v1"
	TinfoilVCEKCollateral    = "https://tinfoil.sh/collateral/amd-vcek/v1"
	TinfoilCRLCollateral     = "https://tinfoil.sh/collateral/amd-crl/v1"
)

var (
	ErrTinfoilNonced     = errors.New("attestation: the Tinfoil document is not a v3 SEV-SNP attestation with its VCEK")
	ErrTinfoilReportData = errors.New("attestation: REPORT_DATA does not bind the nonce and the document's crypto material")
)

// TinfoilNonced is Tinfoil's v3 attestation document, plus the host it was fetched from.
type TinfoilNonced struct {
	Host           string              `json:"host"`
	Format         string              `json:"format"`
	Challenge      TinfoilChallenge    `json:"challenge"`
	CPUEvidence    TinfoilCPUEvidence  `json:"cpu_evidence"`
	CryptoMaterial string              `json:"crypto_material"`
	DeviceEvidence string              `json:"device_evidence"`
	Collateral     []TinfoilCollateral `json:"collateral"`
}

type TinfoilChallenge struct {
	Nonce               string `json:"nonce"`
	ReportData          string `json:"report_data"`
	ReportDataAlgorithm string `json:"report_data_algorithm"`
}

type TinfoilCPUEvidence struct {
	Format       string          `json:"format"`
	ReportBase64 string          `json:"report_base64"`
	Endorsed     TinfoilEndorsed `json:"endorsed"`
}

type TinfoilEndorsed struct {
	CryptoMaterialHash string `json:"crypto_material_hash"`
	DeviceEvidenceHash string `json:"device_evidence_hash"`
}

type TinfoilCollateral struct {
	ID       string          `json:"id"`
	Role     string          `json:"role"`
	Format   string          `json:"format"`
	Subjects []string        `json:"subjects,omitempty"`
	Data     json.RawMessage `json:"data"`
}

// AMDCollateral reports whether c is AMD's VCEK or CRL.
func (c TinfoilCollateral) AMDCollateral() bool {
	return c.Format == TinfoilVCEKCollateral || c.Format == TinfoilCRLCollateral
}

func (c TinfoilCollateral) IntelCollateral() bool {
	return c.Format == TinfoilIntelPCSCollateral
}

// Relayed reports whether c is collateral Morse reads or relays: AMD's VCEK and CRL, and the Sigstore
// bundle of the router's release.
func (c TinfoilCollateral) Relayed() bool {
	return c.AMDCollateral() || c.Format == TinfoilCodeCollateral
}

// Code is the data of the document's sigstore-code collateral, or nil.
func (d TinfoilNonced) Code() json.RawMessage {
	i := slices.IndexFunc(d.Collateral, func(c TinfoilCollateral) bool { return c.Format == TinfoilCodeCollateral })
	if i < 0 {
		return nil
	}
	return d.Collateral[i].Data
}

// VCEK is the DER of the VCEK the document's AMD collateral carries.
func (d TinfoilNonced) VCEK() ([]byte, error) {
	i := slices.IndexFunc(d.Collateral, func(c TinfoilCollateral) bool { return c.Format == TinfoilVCEKCollateral })
	if i < 0 {
		return nil, fmt.Errorf("%w: no %s collateral", ErrTinfoilNonced, TinfoilVCEKCollateral)
	}
	var data struct {
		VCEK string `json:"vcek_der_base64"`
	}
	if err := json.Unmarshal(d.Collateral[i].Data, &data); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTinfoilNonced, err)
	}
	der, err := base64.StdEncoding.DecodeString(data.VCEK)
	if err != nil || len(der) == 0 {
		return nil, fmt.Errorf("%w: the VCEK is not base64 DER", ErrTinfoilNonced)
	}
	return der, nil
}

func (d TinfoilNonced) CRL() []byte {
	i := slices.IndexFunc(d.Collateral, func(c TinfoilCollateral) bool { return c.Format == TinfoilCRLCollateral })
	if i < 0 {
		return nil
	}
	var data struct {
		CRL string `json:"crl_der_base64"`
	}
	if json.Unmarshal(d.Collateral[i].Data, &data) != nil {
		return nil
	}
	der, _ := base64.StdEncoding.DecodeString(data.CRL)
	return der
}

func (d TinfoilNonced) Turin() bool {
	raw, err := base64.StdEncoding.DecodeString(d.CPUEvidence.ReportBase64)
	if err != nil || len(raw) != snpReportLen {
		return false
	}
	report, err := abi.ReportToProto(raw)
	if err != nil {
		return false
	}
	turin, _ := isTurin(report)
	return turin
}

func (d TinfoilNonced) TDX() bool {
	return d.CPUEvidence.Format == TinfoilTDXEvidence
}

func (p Policy) VerifyTinfoilNonced(ctx context.Context, raw []byte, nonce Nonce, host string) (TinfoilReport, error) {
	var d TinfoilNonced
	if err := json.Unmarshal(raw, &d); err != nil {
		return TinfoilReport{}, fmt.Errorf("%w: %w", ErrTinfoilNonced, err)
	}
	switch {
	case d.Host != host:
		return TinfoilReport{}, fmt.Errorf("%w: it is for host %q, not %q", ErrTinfoilNonced, d.Host, host)
	case d.Format != TinfoilNoncedFormat:
		return TinfoilReport{}, fmt.Errorf("%w: format %q", ErrTinfoilNonced, d.Format)
	case d.Challenge.ReportDataAlgorithm != tinfoilReportDataV1:
		return TinfoilReport{}, fmt.Errorf("%w: report data algorithm %q", ErrTinfoilNonced, d.Challenge.ReportDataAlgorithm)
	case d.CPUEvidence.Format == TinfoilTDXEvidence:
		return p.verifyTinfoilTDX(ctx, d, nonce, host)
	case d.CPUEvidence.Format != tinfoilSNPEvidence:
		return TinfoilReport{}, fmt.Errorf("%w: cpu evidence format %q", ErrTinfoilNonced, d.CPUEvidence.Format)
	}
	rawReport, err := base64.StdEncoding.DecodeString(d.CPUEvidence.ReportBase64)
	if err != nil || len(rawReport) != snpReportLen {
		return TinfoilReport{}, fmt.Errorf("%w: the report is not base64 of %d bytes", ErrTinfoilNonced, snpReportLen)
	}
	report, err := abi.ReportToProto(rawReport)
	if err != nil {
		return TinfoilReport{}, fmt.Errorf("%w: %w", ErrSNPReport, err)
	}
	vcek, err := d.VCEK()
	if err != nil {
		return TinfoilReport{}, err
	}
	notAfter, err := p.verifySNP(report, vcek, d.CRL())
	if err != nil {
		return TinfoilReport{}, err
	}
	if turin, _ := isTurin(report); turin {
		until, err := p.checkTinfoilPlatform(report, d)
		if err != nil {
			return TinfoilReport{}, err
		}
		if until.Before(notAfter) {
			notAfter = until
		}
	}
	material, err := base64.StdEncoding.DecodeString(d.CryptoMaterial)
	if err != nil {
		return TinfoilReport{}, fmt.Errorf("%w: crypto_material is not base64", ErrTinfoilNonced)
	}
	device, err := base64.StdEncoding.DecodeString(d.DeviceEvidence)
	if err != nil {
		return TinfoilReport{}, fmt.Errorf("%w: device_evidence is not base64", ErrTinfoilNonced)
	}
	if want := tinfoilReportData(nonce, material, device); !bytes.Equal(report.GetReportData(), want[:]) {
		return TinfoilReport{}, fmt.Errorf("%w: REPORT_DATA %x, want %x", ErrTinfoilReportData, report.GetReportData(), want)
	}
	keys, err := tinfoilKeys(material)
	if err != nil {
		return TinfoilReport{}, err
	}
	r := tinfoilReport(host, report, keys, notAfter)
	r.Provenance = ProveRouterRelease(d.Code())
	return r, nil
}

func tinfoilReportData(nonce Nonce, material, device []byte) [64]byte {
	m, d := sha256.Sum256(material), sha256.Sum256(device)
	h := sha256.New()
	h.Write([]byte(tinfoilReportDataV1))
	h.Write(nonce[:])
	h.Write(m[:])
	h.Write(d[:])
	var out [64]byte
	copy(out[:], h.Sum(nil))
	return out
}

type tinfoilKeySet struct {
	tls    aci.SPKI
	hpke   [32]byte
	hpkePQ *[ehbp.XWingPublicKeyLen]byte
}

func validateTinfoilHPKEPQ(raw *[ehbp.XWingPublicKeyLen]byte) error {
	// why: FIPS 203 section 7.2 requires ML-KEM-768 encapsulation keys to have every 12-bit coefficient < 3329.
	if _, err := hpke.MLKEM768X25519().NewPublicKey(raw[:]); err != nil {
		return fmt.Errorf("%w: crypto_material's hpke-pq key is invalid: %w", ErrTinfoilNonced, err)
	}
	pub, err := ecdh.X25519().NewPublicKey(raw[mlkem.EncapsulationKeySize768:])
	if err != nil {
		return fmt.Errorf("%w: crypto_material's hpke-pq key has invalid X25519 half: %w", ErrTinfoilNonced, err)
	}
	var ones [32]byte
	for i := range ones {
		ones[i] = 1
	}
	sk, err := ecdh.X25519().NewPrivateKey(ones[:])
	if err != nil {
		return fmt.Errorf("%w: %w", ErrTinfoilNonced, err)
	}
	if _, err := sk.ECDH(pub); err != nil {
		return fmt.Errorf("%w: crypto_material's hpke-pq key has low-order X25519 half: %w", ErrTinfoilNonced, err)
	}
	return nil
}

type tinfoilCryptoItem struct {
	ID     string `json:"id"`
	Format string `json:"format"`
	Data   string `json:"data"`
}

func decodeTinfoilFixedKey(item tinfoilCryptoItem, wantFormat string, dst []byte) error {
	if item.Format != wantFormat || len(item.Data) != hex.EncodedLen(len(dst)) {
		return fmt.Errorf("%w: crypto_material's %s key is not %s", ErrTinfoilNonced, item.ID, wantFormat)
	}
	if _, err := hex.Decode(dst, []byte(item.Data)); err != nil {
		return fmt.Errorf("%w: crypto_material's %s key is not hex", ErrTinfoilNonced, item.ID)
	}
	return nil
}

func tinfoilKeys(material []byte) (tinfoilKeySet, error) {
	var cm struct {
		Format string              `json:"format"`
		Items  []tinfoilCryptoItem `json:"items"`
	}
	if err := json.Unmarshal(material, &cm); err != nil || cm.Format != tinfoilCryptoMaterialV1 {
		return tinfoilKeySet{}, fmt.Errorf("%w: crypto_material is not %s", ErrTinfoilNonced, tinfoilCryptoMaterialV1)
	}
	seen := map[string]struct{}{}
	var out tinfoilKeySet
	var hasTLS, hasHPKE bool
	for _, item := range cm.Items {
		if _, dup := seen[item.ID]; dup {
			return tinfoilKeySet{}, fmt.Errorf("%w: crypto_material lists %q twice", ErrTinfoilNonced, item.ID)
		}
		seen[item.ID] = struct{}{}
		if err := readTinfoilCryptoItem(item, &out, &hasTLS, &hasHPKE); err != nil {
			return tinfoilKeySet{}, err
		}
	}
	if !hasTLS || !hasHPKE {
		return tinfoilKeySet{}, fmt.Errorf("%w: crypto_material lacks the tls or the hpke key", ErrTinfoilNonced)
	}
	return out, nil
}

func readTinfoilCryptoItem(item tinfoilCryptoItem, out *tinfoilKeySet, hasTLS, hasHPKE *bool) error {
	switch item.ID {
	case "tls":
		*hasTLS = true
		return decodeTinfoilFixedKey(item, tinfoilSPKIFingerprint, out.tls[:])
	case "hpke":
		*hasHPKE = true
		return decodeTinfoilFixedKey(item, tinfoilX25519HPKE, out.hpke[:])
	case "hpke-pq":
		var pq [ehbp.XWingPublicKeyLen]byte
		if err := decodeTinfoilFixedKey(item, tinfoilMLKEM768X25519Key, pq[:]); err != nil {
			return err
		}
		if err := validateTinfoilHPKEPQ(&pq); err != nil {
			return err
		}
		out.hpkePQ = &pq
	}
	return nil
}
