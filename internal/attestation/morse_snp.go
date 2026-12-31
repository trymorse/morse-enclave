package attestation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/go-sev-guest/abi"
	spb "github.com/google/go-sev-guest/proto/sevsnp"
)

const (
	amdTurinVCEKURL = "https://kdsintf.amd.com/vcek/v1/Turin/"
	amdTurinCRLURL  = amdTurinVCEKURL + "crl"

	snpKMRTag       = "snp-kmr-v1"
	snpKMRHeaderLen = 16
	snpKMRRegisters = 16
)

var (
	ErrMorseMeasurement = errors.New("attestation: the Morse host launch MEASUREMENT does not match any pinned image")
	ErrMorseHostData    = errors.New("attestation: the Morse host HOST_DATA does not match the pinned launch file")
	ErrMorseVMPL        = errors.New("attestation: the Morse host report was not asked for from VMPL 0")
	ErrAMDCollateral    = errors.New("attestation: AMD collateral could not be fetched, so the SEV-SNP report was not judged")
)

type SNPReportData string

const (
	SNPReportDataCaller SNPReportData = "caller"
	SNPReportDataKMR    SNPReportData = snpKMRTag
)

type MorseSNPPin struct {
	Name        string        `json:"name"`
	Measurement Register      `json:"measurement"`
	ReportData  SNPReportData `json:"report_data"`
}

func (MorseSNPPin) morseImagePin()      {}
func (s MorseSNPPin) ImageName() string { return s.Name }

func (s MorseSNPPin) complete() bool {
	known := s.ReportData == SNPReportDataCaller || s.ReportData == SNPReportDataKMR
	return s.Name != "" && s.Measurement != (Register{}) && known
}

// why: a kernel with measurement registers on signs its register state with the caller's bytes; Morse hosts extend
// none, so only the untouched state is accepted (attestation-rs, platforms/snp/measurement_registers.rs).
func (s MorseSNPPin) signedReportData(asked [quoteReportDataLen]byte) [quoteReportDataLen]byte {
	if s.ReportData == SNPReportDataCaller {
		return asked
	}
	var out [quoteReportDataLen]byte
	h := sha512.New384()
	h.Write([]byte(snpKMRTag))
	h.Write(out[:snpKMRHeaderLen])
	h.Write(make([]byte, snpKMRRegisters*registerLen))
	h.Write(asked[:])
	copy(out[snpKMRHeaderLen:], h.Sum(nil))
	return out
}

type MorseSNPGuest struct {
	Measurement Register
	HostData    [sha256.Size]byte
	ChipID      string
	TCB         string
	KeyNotAfter time.Time
	VCEK        []byte
	CRL         []byte
}

func (MorseSNPGuest) morseGuest() {}

func (g MorseSNPGuest) notAfter(gpu time.Time) time.Time {
	if g.KeyNotAfter.Before(gpu) {
		return g.KeyNotAfter
	}
	return gpu
}

func (g MorseSNPGuest) facts() []any {
	return []any{"platform", "snp", "measurement", g.Measurement.String(), "chip_id", g.ChipID, "tcb", g.TCB}
}

type morseSNPEvidence struct{ report, vcek []byte }

func (morseSNPEvidence) morseEvidence() {}

// why: the pins are judged before the signature, so a host Morse does not run never makes a call to AMD.
func (p Policy) verifyMorseSNP(ctx context.Context, ev morseSNPEvidence, asked [quoteReportDataLen]byte, pins MorsePins) (MorseGuest, string, error) {
	report, err := parseWholeSNPReport(ev.report)
	if err != nil {
		return nil, "", err
	}
	turin, err := isTurin(report)
	if err != nil {
		return nil, "", err
	}
	if !turin {
		return nil, "", fmt.Errorf("%w: a Morse SEV-SNP host runs on AMD Turin", ErrSNPReport)
	}
	image, err := matchMorseSNPPin(Register(report.GetMeasurement()), pins.Images)
	if err != nil {
		return nil, "", err
	}
	if want := image.signedReportData(asked); !bytes.Equal(report.GetReportData(), want[:]) {
		return nil, "", fmt.Errorf("%w: SEV-SNP report", ErrQuoteReportData)
	}
	if report.GetVmpl() != 0 {
		return nil, "", fmt.Errorf("%w: VMPL %d", ErrMorseVMPL, report.GetVmpl())
	}
	hostData := [sha256.Size]byte(report.GetHostData())
	if err := checkMorseHostData(pins.HostKind, hostData); err != nil {
		return nil, "", err
	}
	judged, err := p.verifyMorseSNPKeys(ctx, report, ev.vcek)
	if err != nil {
		return nil, "", err
	}
	return MorseSNPGuest{
		Measurement: image.Measurement,
		HostData:    hostData,
		ChipID:      hex.EncodeToString(report.GetChipId()),
		TCB:         readTurinTCB(report.GetReportedTcb()).String(),
		KeyNotAfter: judged.notAfter,
		VCEK:        judged.vcek,
		CRL:         judged.crl,
	}, image.Name, nil
}

// why: go-sev-guest checks the signature over the report it parsed, which drops the high bits of the CPU stepping, so
// a byte changed after signing could pass unless the parsed report writes back to the bytes received.
func parseWholeSNPReport(raw []byte) (*spb.Report, error) {
	report, err := abi.ReportToProto(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSNPReport, err)
	}
	if written, err := abi.ReportToAbiBytes(report); err != nil || !bytes.Equal(written, raw) {
		return nil, fmt.Errorf("%w: the report holds bytes its fields do not account for", ErrSNPReport)
	}
	return report, nil
}

type judgedSNPKeys struct {
	vcek, crl []byte
	notAfter  time.Time
}

func (p Policy) verifyMorseSNPKeys(ctx context.Context, report *spb.Report, vcek []byte) (judgedSNPKeys, error) {
	collateral := p.collateral.For(ctx)
	if len(vcek) == 0 {
		_, fetched, err := collateral.Get(turinVCEKURL(report))
		if err != nil {
			return judgedSNPKeys{}, Outage{Err: fmt.Errorf("%w: %w", ErrAMDCollateral, err)}
		}
		vcek = fetched
	}
	_, crl, err := collateral.Get(amdTurinCRLURL)
	if err != nil {
		return judgedSNPKeys{}, Outage{Err: fmt.Errorf("%w: %w", ErrAMDCollateral, err)}
	}
	notAfter, err := p.verifySNP(report, vcek, crl)
	if err != nil {
		return judgedSNPKeys{}, err
	}
	return judgedSNPKeys{vcek: vcek, crl: crl, notAfter: notAfter}, nil
}

func turinVCEKURL(report *spb.Report) string {
	tcb := readTurinTCB(report.GetReportedTcb())
	return fmt.Sprintf("%s%x?blSPL=%02d&teeSPL=%02d&snpSPL=%02d&ucodeSPL=%02d&fmcSPL=%02d", amdTurinVCEKURL,
		report.GetChipId()[:turinHWIDLen], tcb.bootloader, tcb.tee, tcb.snp, tcb.microcode, tcb.fmc)
}

func matchMorseSNPPin(measurement Register, images []MorseImagePin) (MorseSNPPin, error) {
	for _, image := range images {
		if pin, ok := image.(MorseSNPPin); ok && pin.Measurement == measurement {
			return pin, nil
		}
	}
	return MorseSNPPin{}, fmt.Errorf("%w: measurement=%s", ErrMorseMeasurement, measurement)
}

// why: the ConfOS initrd refuses to boot unless HOST_DATA is the SHA-256 of the launch file it was given.
func checkMorseHostData(kind MorseHostKind, observed [sha256.Size]byte) error {
	switch k := kind.(type) {
	case PinnedConfOSHosts:
		i := slices.IndexFunc(k.LaunchFiles, func(pin MorseLaunchPin) bool { return sha256.Sum256([]byte(pin.Content)) == observed })
		if i < 0 {
			return fmt.Errorf("%w: HOST_DATA %x is no pinned launch file's", ErrMorseHostData, observed)
		}
		return CheckConfOSLaunchFile([]byte(k.LaunchFiles[i].Content))
	case ConfOSHost:
		if err := CheckConfOSLaunchFile(k.LaunchFile); err != nil {
			return err
		}
		if want := sha256.Sum256(k.LaunchFile); observed != want {
			return fmt.Errorf("%w: HOST_DATA %x, launch file %x", ErrMorseHostData, observed, want)
		}
		return nil
	case MeasuredRTMR3Host:
		return fmt.Errorf("%w: a SEV-SNP host has no RTMR3", ErrPins)
	default:
		panic(fmt.Sprintf("attestation: unhandled MorseHostKind %T", kind))
	}
}
