package attestation

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"slices"
	"time"

	"github.com/google/go-sev-guest/abi"
	spb "github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/google/go-sev-guest/verify"
	"github.com/google/go-sev-guest/verify/trust"
)

// why: go-sev-guest, to v0.15.0 and past it, refuses a Turin VCEK's fmcSPL extension and 8-byte hwID,
// so the chain and extensions are checked here, against the Turin roots it embeds.

const (
	turinProduct   = "Turin"
	turinHWIDLen   = 8
	amdStructTurin = 1

	platformSMT        = 1 << 0
	platformAliasCheck = 1 << 5
	platformIOMMUSafe  = 1 << 6
)

var amdArc = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1}

// why: AMD's Turin TCB_VERSION starts with FMC, which moves the levels Genoa places at other bytes.
type turinTCB struct{ fmc, bootloader, tee, snp, microcode uint8 }

func readTurinTCB(v uint64) turinTCB {
	return turinTCB{fmc: uint8(v), bootloader: uint8(v >> 8), tee: uint8(v >> 16), snp: uint8(v >> 24), microcode: uint8(v >> 56)}
}

func (t turinTCB) String() string {
	return fmt.Sprintf("fmc %d, bootloader %d, tee %d, snp %d, microcode %d", t.fmc, t.bootloader, t.tee, t.snp, t.microcode)
}

func (t turinTCB) below(min turinTCB) bool {
	return t.fmc < min.fmc || t.bootloader < min.bootloader || t.tee < min.tee || t.snp < min.snp || t.microcode < min.microcode
}

var turinFloor = turinTCB{fmc: 1, bootloader: 1, tee: 1, snp: 4, microcode: 82}

var turinFirmwareFloor = firmware{major: 1, minor: 58, build: 0}

type firmware struct{ major, minor, build uint32 }

func (f firmware) below(min firmware) bool {
	return slices.Compare([]uint32{f.major, f.minor, f.build}, []uint32{min.major, min.minor, min.build}) < 0
}

func (f firmware) String() string { return fmt.Sprintf("%d.%d build %d", f.major, f.minor, f.build) }

type turinVCEK struct {
	tcb  uint64
	hwid []byte
}

func verifyTurinChain(report *spb.Report, der []byte, now time.Time) (*x509.Certificate, error) {
	signer, err := abi.ParseSignerInfo(report.GetSignerInfo())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSNPReport, err)
	}
	if signer.SigningKey != abi.VcekReportSigner || signer.MaskChipKey {
		return nil, fmt.Errorf("%w: the report is not signed by an unmasked VCEK (signer info %#x)", ErrSNPReport, report.GetSignerInfo())
	}
	roots, err := trust.GetDefaultRootCerts(turinProduct)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSNPReport, err)
	}
	vcek, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSNPReport, err)
	}
	if key, ok := vcek.PublicKey.(*ecdsa.PublicKey); !ok || key.Curve != elliptic.P384() || vcek.SignatureAlgorithm != x509.SHA384WithRSAPSS {
		return nil, fmt.Errorf("%w: the VCEK is not a P-384 key signed with RSASSA-PSS and SHA-384", ErrSNPReport)
	}
	ark, ask := x509.NewCertPool(), x509.NewCertPool()
	ark.AddCert(roots.ProductCerts.Ark)
	ask.AddCert(roots.ProductCerts.Ask)
	chains, err := vcek.Verify(x509.VerifyOptions{Roots: ark, Intermediates: ask, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSNPReport, err)
	}
	if !slices.ContainsFunc(chains, func(c []*x509.Certificate) bool { return len(c) == 3 }) {
		return nil, fmt.Errorf("%w: the VCEK is not signed by AMD's Turin signing key", ErrSNPReport)
	}
	if err := verify.SnpProtoReportSignature(report, vcek); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSNPReport, err)
	}
	return vcek, nil
}

func parseTurinVCEK(vcek *x509.Certificate) (turinVCEK, error) {
	exts := map[string][]byte{}
	for _, e := range vcek.Extensions {
		if len(e.Id) <= len(amdArc) || !e.Id[:len(amdArc)].Equal(amdArc) {
			continue
		}
		name := e.Id[len(amdArc):].String()
		if _, seen := exts[name]; seen {
			return turinVCEK{}, fmt.Errorf("the VCEK carries AMD extension %s twice", name)
		}
		exts[name] = e.Value
	}
	level := func(name string) (uint8, error) {
		var n int
		if rest, err := asn1.Unmarshal(exts[name], &n); err != nil || len(rest) != 0 || n < 0 || n > 255 {
			return 0, fmt.Errorf("the VCEK's AMD extension %s is not a byte", name)
		}
		return uint8(n), nil
	}
	structVersion, err := level("1")
	if err != nil {
		return turinVCEK{}, err
	}
	if structVersion != amdStructTurin {
		return turinVCEK{}, fmt.Errorf("the VCEK's struct version is %d, not Turin's %d", structVersion, amdStructTurin)
	}
	var product string
	if rest, err := asn1.UnmarshalWithParams(exts["2"], &product, "ia5"); err != nil || len(rest) != 0 || product != turinProduct {
		return turinVCEK{}, fmt.Errorf("the VCEK is for product %q, not %s", product, turinProduct)
	}
	var tcb uint64
	for at, name := range map[int]string{0: "3.9", 1: "3.1", 2: "3.2", 3: "3.3", 4: "3.5", 5: "3.6", 6: "3.7", 7: "3.8"} {
		n, err := level(name)
		if err != nil {
			return turinVCEK{}, err
		}
		tcb |= uint64(n) << (8 * at)
	}
	hwid := exts["4"]
	if len(hwid) != turinHWIDLen {
		return turinVCEK{}, fmt.Errorf("the VCEK's hwID is %d bytes, not %d", len(hwid), turinHWIDLen)
	}
	return turinVCEK{tcb: tcb, hwid: hwid}, nil
}

// why: a Turin VCEK's hwID is the first 8 bytes of CHIP_ID, and Turin reports leave the rest zero.
func turinVCEKNamesReport(report *spb.Report, cert *x509.Certificate) error {
	vcek, err := parseTurinVCEK(cert)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSNPVCEK, err)
	}
	if report.GetReportedTcb() != vcek.tcb {
		return fmt.Errorf("%w: REPORTED_TCB %s, VCEK TCB %s", ErrSNPVCEK, readTurinTCB(report.GetReportedTcb()), readTurinTCB(vcek.tcb))
	}
	chip := report.GetChipId()
	want := make([]byte, abi.ChipIDSize)
	copy(want, vcek.hwid)
	if !bytes.Equal(chip, want) || bytes.Count(chip, []byte{0}) == len(chip) {
		return fmt.Errorf("%w: CHIP_ID %x, VCEK HWID %s", ErrSNPVCEK, chip, hex.EncodeToString(vcek.hwid))
	}
	return nil
}

// why: Tinfoil's own Turin rule leaves TSME off, so it is not required.
func refuseTurinFirmware(report *spb.Report) error {
	running := firmware{report.GetCurrentMajor(), report.GetCurrentMinor(), report.GetCurrentBuild()}
	committed := firmware{report.GetCommittedMajor(), report.GetCommittedMinor(), report.GetCommittedBuild()}
	if running != committed || report.GetCurrentTcb() != report.GetCommittedTcb() {
		return fmt.Errorf("%w: the firmware is provisional: %s runs and %s is committed", ErrSNPFloor, running, committed)
	}
	if running.below(turinFirmwareFloor) {
		return fmt.Errorf("%w: firmware %s is older than %s", ErrSNPFloor, running, turinFirmwareFloor)
	}
	for _, tcb := range []struct {
		name  string
		value uint64
	}{{"reported", report.GetReportedTcb()}, {"current", report.GetCurrentTcb()}, {"committed", report.GetCommittedTcb()}, {"launch", report.GetLaunchTcb()}} {
		if got := readTurinTCB(tcb.value); got.below(turinFloor) {
			return fmt.Errorf("%w: the %s TCB %s is under %s", ErrSNPFloor, tcb.name, got, turinFloor)
		}
	}
	info := report.GetPlatformInfo()
	if info&platformSMT != 0 || info&platformAliasCheck == 0 || info&platformIOMMUSafe == 0 {
		return fmt.Errorf("%w: the platform's flags %#x have SMT on, the memory alias check unfinished or the IOMMU write fix missing", ErrSNPFloor, info)
	}
	return nil
}
