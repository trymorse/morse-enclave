package attestation

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
)

const (
	MorseKeyReleaseVersion   = "morse/modelhost-key-release/v1"
	MorseKeyReleaseVersionV2 = "morse/modelhost-key-release/v2"
)

var (
	ErrMorseReportHost      = errors.New("attestation: the Morse key release report names another host")
	ErrMorseLaunchNotListed = errors.New("attestation: the shared approved list does not carry this Morse host's launch")
)

type MorseHostIdentity interface {
	MorseHostKind
	LaunchRTMR3() (Register, error)
}

func (h ConfOSHost) LaunchRTMR3() (Register, error) {
	if err := CheckConfOSLaunchFile(h.LaunchFile); err != nil {
		return Register{}, err
	}
	return ConfOSLaunchRTMR3(h.LaunchFile), nil
}

func (h MeasuredRTMR3Host) LaunchRTMR3() (Register, error) {
	if h.ExpectedRTMR3 == (Register{}) {
		return Register{}, fmt.Errorf("%w: expected RTMR3 pin is empty", ErrPins)
	}
	return h.ExpectedRTMR3, nil
}

func (p MorsePins) CheckLaunchListed(identity MorseHostIdentity) error {
	if identity == nil {
		return fmt.Errorf("%w: the host has no measured identity", ErrPins)
	}
	launch, err := identity.LaunchRTMR3()
	if err != nil {
		return err
	}
	shared, ok := p.HostKind.(PinnedConfOSHosts)
	if !ok {
		return fmt.Errorf("%w: a host's launch is checked against the shared list, not %T", ErrPins, p.HostKind)
	}
	if !slices.ContainsFunc(shared.LaunchFiles, func(pin MorseLaunchPin) bool { return ConfOSLaunchRTMR3([]byte(pin.Content)) == launch }) {
		return fmt.Errorf("%w: rtmr3 %s", ErrMorseLaunchNotListed, launch)
	}
	return nil
}

func (p MorsePins) ForHost(identity MorseHostIdentity) (MorsePins, error) {
	if err := p.CheckLaunchListed(identity); err != nil {
		return MorsePins{}, err
	}
	p.HostKind = identity
	return p, nil
}

type MorseKeyReleaseClaim struct {
	HostID   string
	Identity MorseHostIdentity
	Nonce    Nonce
}

func MorseKeyReleaseReportData(b MorseBinding, hostID string, nonce [sha256.Size]byte) [quoteReportDataLen]byte {
	version := MorseKeyReleaseVersion
	if b.UsageKey.IsMLDSA65() {
		version = MorseKeyReleaseVersionV2
	}
	host := sha256.Sum256([]byte(hostID))
	return morseCommitment(version, host[:], b, nonce)
}

func (p Policy) VerifyMorseKeyRelease(ctx context.Context, raw []byte, claim MorseKeyReleaseClaim, pins MorsePins) (MorseReport, error) {
	if claim.HostID == "" || claim.Identity == nil {
		return MorseReport{}, fmt.Errorf("%w: a key release names one host and its measured identity", ErrPins)
	}
	pins, err := pins.ForHost(claim.Identity)
	if err != nil {
		return MorseReport{}, err
	}
	return p.verifyMorseReport(ctx, raw, morseExpected{purpose: morseKeyRelease{hostID: claim.HostID}, nonce: claim.Nonce, pins: pins})
}

type morsePurpose interface {
	acceptsVersion(v string) bool
	checkHostID(reported string) error
	reportData(b MorseBinding, nonce [sha256.Size]byte) [quoteReportDataLen]byte
}

type morseClientReport struct{}

func (morseClientReport) acceptsVersion(v string) bool {
	return v == MorseAttestVersion || v == MorseAttestVersionV3
}
func (morseClientReport) checkHostID(string) error { return nil }

func (morseClientReport) reportData(b MorseBinding, nonce [sha256.Size]byte) [quoteReportDataLen]byte {
	return MorseReportData(b, nonce)
}

type morseKeyRelease struct{ hostID string }

func (morseKeyRelease) acceptsVersion(v string) bool {
	return v == MorseKeyReleaseVersion || v == MorseKeyReleaseVersionV2
}

func (k morseKeyRelease) checkHostID(reported string) error {
	if reported != k.hostID {
		return fmt.Errorf("%w: got %q, want %q", ErrMorseReportHost, reported, k.hostID)
	}
	return nil
}

func (k morseKeyRelease) reportData(b MorseBinding, nonce [sha256.Size]byte) [quoteReportDataLen]byte {
	return MorseKeyReleaseReportData(b, k.hostID, nonce)
}

type morseExpected struct {
	purpose morsePurpose
	nonce   Nonce
	pins    MorsePins
}
