package attestation

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
)

const MorseKeyReleaseVersion = "morse/modelhost-key-release/v1"

var ErrMorseReportHost = errors.New("attestation: the Morse key release report names another host")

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

type MorseKeyReleaseClaim struct {
	HostID   string
	Identity MorseHostIdentity
	Nonce    Nonce
}

func MorseKeyReleaseReportData(b MorseBinding, hostID string, nonce [sha256.Size]byte) [quoteReportDataLen]byte {
	host := sha256.Sum256([]byte(hostID))
	return morseCommitment(MorseKeyReleaseVersion, host[:], b, nonce)
}

func (p Policy) VerifyMorseKeyRelease(ctx context.Context, raw []byte, claim MorseKeyReleaseClaim, pins MorsePins) (MorseReport, error) {
	if claim.HostID == "" || claim.Identity == nil {
		return MorseReport{}, fmt.Errorf("%w: a key release names one host and its measured identity", ErrPins)
	}
	pins.HostKind = claim.Identity
	return p.verifyMorseReport(ctx, raw, morseExpected{purpose: morseKeyRelease{hostID: claim.HostID}, nonce: claim.Nonce, pins: pins})
}

type morsePurpose interface {
	version() string
	checkHostID(reported string) error
	reportData(b MorseBinding, nonce [sha256.Size]byte) [quoteReportDataLen]byte
}

type morseClientReport struct{}

func (morseClientReport) version() string          { return MorseAttestVersion }
func (morseClientReport) checkHostID(string) error { return nil }

func (morseClientReport) reportData(b MorseBinding, nonce [sha256.Size]byte) [quoteReportDataLen]byte {
	return MorseReportData(b, nonce)
}

type morseKeyRelease struct{ hostID string }

func (morseKeyRelease) version() string { return MorseKeyReleaseVersion }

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
