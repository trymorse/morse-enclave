package attestation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"morse/backend/internal/e2ee/ehbp"
	"morse/backend/internal/nras"
	"morse/backend/internal/strictjson"
)

const (
	MorseAttestVersion        = "morse/modelhost-attest/v2"
	MorseAttestVersionV3      = "morse/modelhost-attest/v3"
	morseUsageMLDSA65KeyBytes = 1952
	morseGPUNonceSuffix       = "NVIDIA-GPU-EAT-v1"
	morseExpectedGPUArch      = "BLACKWELL"
	confosWorkloadPrefix      = "# confos-oci-workload/v1 "
	confosUserDataKeyPrefix   = "# confos-user-data-key/v1 "
	confosGPUMetricsMarker    = "confos-gpu-metrics"
	morseXWingPublicKeyBytes  = 1216
)

// why: NRAS v3 refuses evidence from NVIDIA driver 595.112.13 and later with error 4024; v4 with claims 4.0 takes it.
const morseGPUClaimsVersion = "4.0"

var (
	ErrMorseReport        = errors.New("attestation: the Morse report is malformed or not a TDX quote or SEV-SNP report with NVIDIA evidence")
	ErrMorseKey           = errors.New("attestation: the Morse report carries an invalid X-Wing public key")
	ErrMorseBootPin       = errors.New("attestation: the Morse host MRTD, RTMR1, or RTMR2 does not match any pinned image")
	ErrMorseLaunchRTMR3   = errors.New("attestation: the Morse host RTMR3 does not match the pinned launch binding")
	ErrMorseLaunchSSH     = errors.New("attestation: the ConfOS launch file contains an SSH key or non-comment line")
	ErrMorseLaunchDocker  = errors.New("attestation: the ConfOS launch file grants Docker socket access")
	ErrMorseLaunchMetrics = errors.New("attestation: the ConfOS launch file enables external GPU metrics")
	ErrMorseLaunchPolicy  = errors.New("attestation: the ConfOS launch file violates the digest-pinned no-SSH workload policy")
	ErrMorseDigestPin     = errors.New("attestation: the Morse report boot_digest or model_digest is not pinned")
	ErrMorseGPUArch       = errors.New("attestation: the Morse host GPU evidence is not NVIDIA Blackwell")
)

type MorseHostKind interface {
	morseHostKind()
	HostKindName() string
}

type ConfOSHost struct {
	LaunchFile []byte
}

func (ConfOSHost) morseHostKind()       {}
func (ConfOSHost) HostKindName() string { return "confos" }

type MorseLaunchPin struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

type PinnedConfOSHosts struct {
	LaunchFiles []MorseLaunchPin
}

func (PinnedConfOSHosts) morseHostKind()       {}
func (PinnedConfOSHosts) HostKindName() string { return "confos" }

type MeasuredRTMR3Host struct {
	ExpectedRTMR3 Register
}

func (MeasuredRTMR3Host) morseHostKind()       {}
func (MeasuredRTMR3Host) HostKindName() string { return "measured-rtmr3" }

type MorseImagePin interface {
	morseImagePin()
	ImageName() string
	complete() bool
}

// why: RTMR0 mixes VMM-supplied ACPI/TD-HOB topology data and is deliberately unpinned on ConfOS, where the
// measured kernel enforces a built-in trusted DSDT pinned through RTMR2.
type MorseBootPin struct {
	Name  string   `json:"name"`
	MRTD  Register `json:"mrtd"`
	RTMR1 Register `json:"rtmr1"`
	RTMR2 Register `json:"rtmr2"`
}

func (MorseBootPin) morseImagePin()      {}
func (b MorseBootPin) ImageName() string { return b.Name }

func (b MorseBootPin) complete() bool {
	return b.Name != "" && b.MRTD != (Register{}) && b.RTMR1 != (Register{}) && b.RTMR2 != (Register{})
}

func (b MorseBootPin) matches(m Measured) bool {
	return m.MRTD == b.MRTD && m.RTMR1 == b.RTMR1 && m.RTMR2 == b.RTMR2
}

type MorsePins struct {
	HostKind     MorseHostKind
	Images       []MorseImagePin
	BootDigests  [][sha256.Size]byte
	ModelDigests [][sha256.Size]byte
	MinGPUs      int
}

type MorseXWingKey [morseXWingPublicKeyBytes]byte

func (k MorseXWingKey) String() string { return hex.EncodeToString(k[:]) }

func (k MorseXWingKey) Digest() [sha256.Size]byte { return sha256.Sum256(k[:]) }

type MorseUsageKey struct {
	raw []byte
}

func MorseUsageKeyOf(signer ed25519.PrivateKey) MorseUsageKey {
	return MorseUsageKey{raw: bytes.Clone(signer[ed25519.PrivateKeySize-ed25519.PublicKeySize:])}
}

func MorseUsageKeyFromEd25519(pub [ed25519.PublicKeySize]byte) MorseUsageKey {
	return MorseUsageKey{raw: bytes.Clone(pub[:])}
}

func MorseUsageKeyFromMLDSA65(pub []byte) MorseUsageKey {
	return MorseUsageKey{raw: bytes.Clone(pub)}
}

func (k MorseUsageKey) Public() []byte { return k.raw }

func (k MorseUsageKey) IsMLDSA65() bool { return len(k.raw) == morseUsageMLDSA65KeyBytes }

func (k MorseUsageKey) Equal(other MorseUsageKey) bool { return bytes.Equal(k.raw, other.raw) }

type MorseBinding struct {
	PubKey      []byte
	UsageKey    MorseUsageKey
	BootDigest  [sha256.Size]byte
	ModelDigest [sha256.Size]byte
}

type MorseGuest interface {
	morseGuest()
	facts() []any
	notAfter(gpu time.Time) time.Time
}

type MorseTDXGuest struct {
	Measured Measured
	TCB      TCB
}

func (MorseTDXGuest) morseGuest() {}

func (MorseTDXGuest) notAfter(gpu time.Time) time.Time { return gpu }

func (g MorseTDXGuest) facts() []any {
	return []any{"platform", "tdx", "tcb_status", string(g.TCB.Status)}
}

type MorseReport struct {
	HostKind      string
	ImageName     string
	EHBPPublicKey MorseXWingKey
	UsageKey      MorseUsageKey
	BootDigest    [sha256.Size]byte
	ModelDigest   [sha256.Size]byte
	Guest         MorseGuest
	GPUs          []string
	GPUVerdict    GPUVerdict
	Endpoint      Endpoint[MorseXWingKey]
}

func (r MorseReport) Facts() []any {
	return append([]any{
		"endpoint", r.Endpoint.ID,
		"host_kind", r.HostKind,
		"image", r.ImageName,
		"not_after", r.Endpoint.NotAfter.UTC().Format(time.RFC3339),
		"boot_digest", hex.EncodeToString(r.BootDigest[:]),
		"model_digest", hex.EncodeToString(r.ModelDigest[:]),
		"gpu_count", len(r.GPUs),
	}, r.Guest.facts()...)
}

type morseWireReport struct {
	Version       string             `json:"version"`
	HostID        string             `json:"host_id"`
	Nonce         string             `json:"nonce"`
	EHBPPublicKey string             `json:"ehbp_public_key"`
	UsageKey      string             `json:"usage_public_key"`
	BootDigest    string             `json:"boot_digest"`
	ModelDigest   string             `json:"model_digest"`
	ReportData    string             `json:"report_data"`
	Attestation   morseWireAttestAPI `json:"attestation"`
}

type morseWireAttestAPI struct {
	Platform  string                `json:"platform"`
	Evidence  json.RawMessage       `json:"evidence"`
	NvidiaGPU *morseWireNvidiaGroup `json:"nvidia_gpu"`
}

type morseWireTDXEvidence struct {
	Quote      string `json:"quote"`
	CCEventLog string `json:"cc_eventlog"`
}

type morseWireSNPEvidence struct {
	Report    string `json:"attestation_report"`
	CertChain *struct {
		VCEK string `json:"vcek"`
	} `json:"cert_chain"`
}

type morseEvidence interface{ morseEvidence() }

type morseTDXEvidence struct{ quote []byte }

func (morseTDXEvidence) morseEvidence() {}

type morseWireNvidiaGroup struct {
	Binding morseWireNvidiaBinding  `json:"binding"`
	Devices []morseWireNvidiaDevice `json:"devices"`
}

type morseWireNvidiaBinding struct {
	Algo string `json:"algo"`
	Kind string `json:"kind"`
}

type morseWireNvidiaDevice struct {
	Arch         string `json:"arch"`
	CertChainB64 string `json:"cert_chain_b64"`
	EvidenceB64  string `json:"evidence_b64"`
	UUID         string `json:"uuid"`
}

type nrasGPUPayload struct {
	Nonce         string             `json:"nonce"`
	Arch          string             `json:"arch"`
	ClaimsVersion string             `json:"claims_version"`
	EvidenceList  []nrasEvidenceItem `json:"evidence_list"`
}

type nrasEvidenceItem struct {
	Evidence    string `json:"evidence"`
	Certificate string `json:"certificate"`
}

func MorseReportData(b MorseBinding, nonce [sha256.Size]byte) [quoteReportDataLen]byte {
	ver := MorseAttestVersion
	if b.UsageKey.IsMLDSA65() {
		ver = MorseAttestVersionV3
	}
	return morseCommitment(ver, nil, b, nonce)
}

func morseCommitment(version string, host []byte, b MorseBinding, nonce [sha256.Size]byte) [quoteReportDataLen]byte {
	h := sha256.New()
	h.Write([]byte(version))
	h.Write([]byte{0})
	h.Write(host)
	h.Write(b.PubKey)
	h.Write(b.UsageKey.Public())
	h.Write(b.BootDigest[:])
	h.Write(b.ModelDigest[:])
	var out [quoteReportDataLen]byte
	copy(out[:sha256.Size], h.Sum(nil))
	copy(out[sha256.Size:], nonce[:])
	return out
}

func MorseGPUNonce(reportData []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write(reportData)
	h.Write([]byte(morseGPUNonceSuffix))
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

// why: ConfOS initrd extends RTMR[3] from zero with SHA-384 of the exact pubkey launch file bytes.
func ConfOSLaunchRTMR3(launchFile []byte) Register {
	digest := sha512.Sum384(launchFile)
	var zero Register
	return Register(sha512.Sum384(append(zero[:], digest[:]...)))
}

func CheckConfOSLaunchFile(launchFile []byte) error {
	if len(launchFile) == 0 {
		return fmt.Errorf("%w: launch file is empty", ErrMorseLaunchPolicy)
	}
	if bytes.IndexByte(launchFile, 0) >= 0 || bytes.IndexByte(launchFile, '\r') >= 0 {
		return fmt.Errorf("%w: launch file contains CR or NUL bytes", ErrMorseLaunchPolicy)
	}
	if !utf8.Valid(launchFile) {
		return fmt.Errorf("%w: launch file is not valid UTF-8", ErrMorseLaunchPolicy)
	}
	var counts confOSLaunchCounts
	for i, line := range strings.Split(string(launchFile), "\n") {
		if err := checkConfOSLaunchLine(line, i+1, &counts); err != nil {
			return err
		}
	}
	if counts.workload != 1 {
		return fmt.Errorf("%w: launch file must declare one %s line", ErrMorseLaunchPolicy, strings.TrimSpace(confosWorkloadPrefix))
	}
	return nil
}

type confOSLaunchCounts struct {
	workload    int
	userDataKey int
}

func checkConfOSLaunchLine(line string, lineNo int, counts *confOSLaunchCounts) error {
	if line == "" {
		return nil
	}
	if !strings.HasPrefix(line, "#") {
		return fmt.Errorf("%w: line %d is not a comment directive", ErrMorseLaunchSSH, lineNo)
	}
	if strings.Contains(strings.ToLower(line), confosGPUMetricsMarker) {
		return fmt.Errorf("%w: line %d enables GPU metrics", ErrMorseLaunchMetrics, lineNo)
	}
	if rest, ok := strings.CutPrefix(line, confosWorkloadPrefix); ok {
		counts.workload++
		if counts.workload > 1 {
			return fmt.Errorf("%w: multiple workload lines", ErrMorseLaunchPolicy)
		}
		return checkConfOSWorkloadJSON(rest)
	}
	if rest, ok := strings.CutPrefix(line, confosUserDataKeyPrefix); ok {
		counts.userDataKey++
		if counts.userDataKey > 1 {
			return fmt.Errorf("%w: multiple user-data-key lines", ErrMorseLaunchPolicy)
		}
		if !json.Valid([]byte(rest)) {
			return fmt.Errorf("%w: line %d has invalid user-data-key JSON", ErrMorseLaunchPolicy, lineNo)
		}
		return nil
	}
	return fmt.Errorf("%w: line %d has an unrecognized directive", ErrMorseLaunchPolicy, lineNo)
}

func checkConfOSWorkloadJSON(raw string) error {
	fields, err := strictjson.Object(strings.NewReader(raw), "image", "command", "env", "docker")
	if err != nil {
		return fmt.Errorf("%w: workload JSON: %w", ErrMorseLaunchPolicy, err)
	}
	if dockerRaw, hasDocker := fields["docker"]; hasDocker {
		var allowDocker bool
		if bytes.Equal(bytes.TrimSpace(dockerRaw), []byte("null")) || json.Unmarshal(dockerRaw, &allowDocker) != nil || allowDocker {
			return fmt.Errorf("%w: docker field is %s", ErrMorseLaunchDocker, strings.TrimSpace(string(dockerRaw)))
		}
	}
	imageRaw, ok := fields["image"]
	if !ok {
		return fmt.Errorf("%w: workload JSON missing image", ErrMorseLaunchPolicy)
	}
	var image string
	if err := json.Unmarshal(imageRaw, &image); err != nil {
		return fmt.Errorf("%w: workload image is not a string", ErrMorseLaunchPolicy)
	}
	if !isDigestPinnedImage(image) {
		return fmt.Errorf("%w: workload image %q is not pinned by @sha256:<64 lowercase hex>", ErrMorseLaunchPolicy, image)
	}
	return nil
}

func isDigestPinnedImage(image string) bool {
	ref, digest, ok := strings.Cut(image, "@sha256:")
	if !ok || ref == "" || strings.ContainsAny(ref, " \t\r\n") {
		return false
	}
	_, valid := ehbp.LowerHex(digest, sha256.Size)
	return valid
}

func (p Policy) VerifyMorse(ctx context.Context, raw []byte, nonce Nonce, pins MorsePins) (MorseReport, error) {
	return p.verifyMorseReport(ctx, raw, morseExpected{purpose: morseClientReport{}, nonce: nonce, pins: pins})
}

func (p Policy) verifyMorseReport(ctx context.Context, raw []byte, want morseExpected) (MorseReport, error) {
	pins := want.pins
	if err := validateMorsePins(pins); err != nil {
		return MorseReport{}, err
	}
	wire, bound, err := parseMorseWire(raw, want)
	if err != nil {
		return MorseReport{}, err
	}
	if err := checkMorseDigestPins(bound.BootDigest, bound.ModelDigest, pins); err != nil {
		return MorseReport{}, err
	}
	wantRD := want.purpose.reportData(bound, [sha256.Size]byte(want.nonce))
	if wire.ReportData != "" && wire.ReportData != hex.EncodeToString(wantRD[:]) {
		return MorseReport{}, fmt.Errorf("%w: report_data %q does not match bound commitment", ErrQuoteReportData, wire.ReportData)
	}
	evidence, err := wire.Attestation.parseEvidence()
	if err != nil {
		return MorseReport{}, err
	}
	now := p.now()
	guest, imageName, err := p.verifyMorseGuest(ctx, evidence, wantRD, pins, now)
	if err != nil {
		return MorseReport{}, err
	}
	gpus, verdict, err := p.verifyMorseGPUs(ctx, wire.Attestation.NvidiaGPU, wantRD[:], pins.MinGPUs, now)
	if err != nil {
		return MorseReport{}, err
	}
	pubKey := MorseXWingKey(bound.PubKey)
	return MorseReport{
		HostKind:      pins.HostKind.HostKindName(),
		ImageName:     imageName,
		EHBPPublicKey: pubKey,
		UsageKey:      bound.UsageKey,
		BootDigest:    bound.BootDigest,
		ModelDigest:   bound.ModelDigest,
		Guest:         guest,
		GPUs:          gpus,
		GPUVerdict:    verdict,
		Endpoint: Endpoint[MorseXWingKey]{
			ID:       pubKey.String(),
			NotAfter: guest.notAfter(verdict.Expires),
			Keys:     []MorseXWingKey{pubKey},
		},
	}, nil
}

func (p Policy) verifyMorseGuest(ctx context.Context, evidence morseEvidence, wantRD [quoteReportDataLen]byte, pins MorsePins, now time.Time) (MorseGuest, string, error) {
	switch ev := evidence.(type) {
	case morseTDXEvidence:
		return p.verifyMorseTDX(ctx, ev, wantRD, pins, now)
	case morseSNPEvidence:
		return p.verifyMorseSNP(ctx, ev, wantRD, pins)
	default:
		panic(fmt.Sprintf("attestation: unhandled morseEvidence %T", evidence))
	}
}

func (p Policy) verifyMorseTDX(ctx context.Context, ev morseTDXEvidence, wantRD [quoteReportDataLen]byte, pins MorsePins, now time.Time) (MorseGuest, string, error) {
	body, tcb, err := p.quoteBoundTo(ctx, ev.quote, wantRD, now, requireUpToDate)
	if err != nil {
		return nil, "", err
	}
	m := measured(body)
	imageName, err := matchMorseBootPin(m, pins.Images)
	if err != nil {
		return nil, "", err
	}
	if err := checkMorseHostKind(pins.HostKind, m.RTMR3); err != nil {
		return nil, "", err
	}
	return MorseTDXGuest{Measured: m, TCB: tcb}, imageName, nil
}

func validateMorsePins(pins MorsePins) error {
	if pins.HostKind == nil {
		return fmt.Errorf("%w: host kind is required", ErrPins)
	}
	if len(pins.Images) == 0 {
		return fmt.Errorf("%w: at least one MorseImagePin is required", ErrPins)
	}
	for _, img := range pins.Images {
		if !img.complete() {
			return fmt.Errorf("%w: image pin %q is incomplete", ErrPins, img.ImageName())
		}
	}
	if len(pins.BootDigests) == 0 {
		return fmt.Errorf("%w: at least one BootDigest pin is required", ErrPins)
	}
	if len(pins.ModelDigests) == 0 {
		return fmt.Errorf("%w: at least one ModelDigest pin is required", ErrPins)
	}
	if pins.MinGPUs < 1 {
		return fmt.Errorf("%w: MinGPUs must be at least 1", ErrPins)
	}
	return nil
}

func parseMorseWire(raw []byte, want morseExpected) (morseWireReport, MorseBinding, error) {
	var wire morseWireReport
	if err := json.Unmarshal(raw, &wire); err != nil {
		return wire, MorseBinding{}, fmt.Errorf("%w: %w", ErrMorseReport, err)
	}
	if !want.purpose.acceptsVersion(wire.Version) {
		return wire, MorseBinding{}, fmt.Errorf("%w: version %q", ErrUnreadable, wire.Version)
	}
	if err := want.purpose.checkHostID(wire.HostID); err != nil {
		return wire, MorseBinding{}, err
	}
	if wire.Nonce != want.nonce.String() {
		return wire, MorseBinding{}, fmt.Errorf("%w: nonce %q does not match %s", ErrQuoteReportData, wire.Nonce, want.nonce)
	}
	bound, err := wire.binding()
	return wire, bound, err
}

func (a morseWireAttestAPI) parseEvidence() (morseEvidence, error) {
	switch a.Platform {
	case "tdx":
		return parseMorseTDXEvidence(a.Evidence)
	case "snp":
		return parseMorseSNPEvidence(a.Evidence)
	default:
		return nil, fmt.Errorf("%w: platform %q is neither tdx nor snp", ErrMorseReport, a.Platform)
	}
}

func parseMorseTDXEvidence(raw json.RawMessage) (morseEvidence, error) {
	var wire morseWireTDXEvidence
	if err := json.Unmarshal(raw, &wire); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMorseReport, err)
	}
	quote, err := base64.StdEncoding.DecodeString(wire.Quote)
	if err != nil || len(quote) == 0 {
		return nil, fmt.Errorf("%w: invalid base64 TDX quote", ErrMorseReport)
	}
	return morseTDXEvidence{quote: quote}, nil
}

func parseMorseSNPEvidence(raw json.RawMessage) (morseEvidence, error) {
	var wire morseWireSNPEvidence
	if err := json.Unmarshal(raw, &wire); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMorseReport, err)
	}
	report, err := base64.StdEncoding.DecodeString(wire.Report)
	if err != nil || len(report) != snpReportLen {
		return nil, fmt.Errorf("%w: the SEV-SNP report is not base64 of %d bytes", ErrMorseReport, snpReportLen)
	}
	if wire.CertChain == nil {
		return morseSNPEvidence{report: report}, nil
	}
	vcek, err := base64.StdEncoding.DecodeString(wire.CertChain.VCEK)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64 VCEK", ErrMorseReport)
	}
	return morseSNPEvidence{report: report, vcek: vcek}, nil
}

func (w morseWireReport) binding() (MorseBinding, error) {
	pubKey, ok := ehbp.LowerHex(w.EHBPPublicKey, morseXWingPublicKeyBytes)
	if !ok {
		return MorseBinding{}, fmt.Errorf("%w: ehbp_public_key is not %d lowercase hex bytes", ErrMorseKey, morseXWingPublicKeyBytes)
	}
	if _, err := hpke.MLKEM768X25519().NewPublicKey(pubKey); err != nil {
		return MorseBinding{}, fmt.Errorf("%w: %w", ErrMorseKey, err)
	}
	var usageKey MorseUsageKey
	if w.Version == MorseAttestVersionV3 || w.Version == MorseKeyReleaseVersionV2 {
		usage, err := base64.RawURLEncoding.Strict().DecodeString(w.UsageKey)
		if err != nil || len(usage) != morseUsageMLDSA65KeyBytes {
			return MorseBinding{}, fmt.Errorf("%w: invalid ML-DSA-65 usage_public_key", ErrMorseReport)
		}
		if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), usage); err != nil {
			return MorseBinding{}, fmt.Errorf("%w: invalid ML-DSA-65 usage_public_key", ErrMorseReport)
		}
		usageKey = MorseUsageKeyFromMLDSA65(usage)
	} else {
		usage, ok := ehbp.LowerHex(w.UsageKey, ed25519.PublicKeySize)
		if !ok {
			return MorseBinding{}, fmt.Errorf("%w: invalid usage_public_key", ErrMorseReport)
		}
		usageKey = MorseUsageKeyFromEd25519([ed25519.PublicKeySize]byte(usage))
	}
	boot, ok := ehbp.LowerHex(w.BootDigest, sha256.Size)
	if !ok {
		return MorseBinding{}, fmt.Errorf("%w: invalid boot_digest", ErrMorseReport)
	}
	model, ok := ehbp.LowerHex(w.ModelDigest, sha256.Size)
	if !ok {
		return MorseBinding{}, fmt.Errorf("%w: invalid model_digest", ErrMorseReport)
	}
	return MorseBinding{PubKey: pubKey, UsageKey: usageKey, BootDigest: [sha256.Size]byte(boot), ModelDigest: [sha256.Size]byte(model)}, nil
}

func checkMorseDigestPins(bootDigest, modelDigest [sha256.Size]byte, pins MorsePins) error {
	if len(pins.BootDigests) > 0 && !slices.Contains(pins.BootDigests, bootDigest) {
		return fmt.Errorf("%w: boot_digest %x is not pinned", ErrMorseDigestPin, bootDigest)
	}
	if len(pins.ModelDigests) > 0 && !slices.Contains(pins.ModelDigests, modelDigest) {
		return fmt.Errorf("%w: model_digest %x is not pinned", ErrMorseDigestPin, modelDigest)
	}
	return nil
}

func matchMorseBootPin(m Measured, images []MorseImagePin) (string, error) {
	for _, image := range images {
		if pin, ok := image.(MorseBootPin); ok && pin.matches(m) {
			return pin.Name, nil
		}
	}
	return "", fmt.Errorf("%w: mrtd=%s rtmr1=%s rtmr2=%s", ErrMorseBootPin, m.MRTD, m.RTMR1, m.RTMR2)
}

func checkMorseHostKind(kind MorseHostKind, observedRTMR3 Register) error {
	switch k := kind.(type) {
	case PinnedConfOSHosts:
		return checkPinnedLaunch(k.LaunchFiles, observedRTMR3)
	case MorseHostIdentity:
		want, err := k.LaunchRTMR3()
		if err != nil {
			return err
		}
		if observedRTMR3 != want {
			return fmt.Errorf("%w: quote rtmr3 %s, expected %s", ErrMorseLaunchRTMR3, observedRTMR3, want)
		}
		return nil
	default:
		panic(fmt.Sprintf("attestation: unhandled MorseHostKind %T", kind))
	}
}

func checkPinnedLaunch(pins []MorseLaunchPin, observedRTMR3 Register) error {
	for _, pin := range pins {
		content := []byte(pin.Content)
		if ConfOSLaunchRTMR3(content) == observedRTMR3 {
			return CheckConfOSLaunchFile(content)
		}
	}
	return fmt.Errorf("%w: quote rtmr3 %s is no pinned launch file's", ErrMorseLaunchRTMR3, observedRTMR3)
}

func (p Policy) verifyMorseGPUs(ctx context.Context, group *morseWireNvidiaGroup, reportData []byte, minGPUs int, now time.Time) ([]string, GPUVerdict, error) {
	items, err := collectBlackwellEvidence(group, minGPUs)
	if err != nil {
		return nil, GPUVerdict{}, err
	}
	gpuNonce := MorseGPUNonce(reportData)
	payload, err := json.Marshal(nrasGPUPayload{
		Nonce:         hex.EncodeToString(gpuNonce[:]),
		Arch:          morseExpectedGPUArch,
		ClaimsVersion: morseGPUClaimsVersion,
		EvidenceList:  items,
	})
	if err != nil {
		return nil, GPUVerdict{}, err
	}
	verdict, err := p.verifyGPU(ctx, payload, gpuNonce, now)
	if err != nil {
		return nil, GPUVerdict{}, err
	}
	gpus, err := checkBlackwellVerdict(verdict, len(items))
	if err != nil {
		return nil, GPUVerdict{}, err
	}
	return gpus, GPUVerdict{Response: verdict.Response, X5C: verdict.X5C, Expires: verdict.Expires}, nil
}

func collectBlackwellEvidence(group *morseWireNvidiaGroup, minGPUs int) ([]nrasEvidenceItem, error) {
	if group == nil || len(group.Devices) == 0 {
		return nil, fmt.Errorf("%w: nvidia_gpu evidence is missing", ErrGPU)
	}
	if group.Binding.Algo != "sha256" || group.Binding.Kind != "concat" {
		return nil, fmt.Errorf("%w: unsupported nvidia_gpu binding %+v", ErrGPU, group.Binding)
	}
	if minGPUs > 0 && len(group.Devices) < minGPUs {
		return nil, fmt.Errorf("%w: %d GPUs reported, need at least %d", ErrGPU, len(group.Devices), minGPUs)
	}
	items := make([]nrasEvidenceItem, 0, len(group.Devices))
	for i, dev := range group.Devices {
		if dev.Arch != morseExpectedGPUArch {
			return nil, fmt.Errorf("%w: device %d arch %q", ErrMorseGPUArch, i, dev.Arch)
		}
		if dev.EvidenceB64 == "" || dev.CertChainB64 == "" {
			return nil, fmt.Errorf("%w: device %d lacks evidence or cert chain", ErrGPU, i)
		}
		items = append(items, nrasEvidenceItem{Evidence: dev.EvidenceB64, Certificate: dev.CertChainB64})
	}
	return items, nil
}

func checkBlackwellVerdict(verdict nras.Verdict, wantCount int) ([]string, error) {
	gpus, err := gpuModels(verdict)
	if err != nil {
		return nil, err
	}
	if len(gpus) != wantCount {
		return nil, fmt.Errorf("%w: NRAS verified %d GPUs, expected %d", ErrGPU, len(gpus), wantCount)
	}
	for _, arch := range gpus {
		if !isBlackwellHWModel(arch) {
			return nil, fmt.Errorf("%w: verified hwmodel %q", ErrMorseGPUArch, arch)
		}
	}
	return gpus, nil
}

func isBlackwellHWModel(hwmodel string) bool {
	upper := strings.ToUpper(hwmodel)
	return strings.HasPrefix(upper, "GB") || upper == morseExpectedGPUArch
}
