package morsetee

import (
	"crypto/sha256"
	"errors"
	"time"

	"morse/backend/internal/attestation"
)

var (
	ErrDisabled       = errors.New("morsetee: morse_tee_hosts runtime switch is off")
	ErrNoHealthyHost  = errors.New("morsetee: no live attested Morse host has a fresh passing report")
	ErrUnknownHost    = errors.New("morsetee: unknown host id")
	ErrKeyNotFound    = errors.New("morsetee: no live attested host holds that boot key")
	ErrHostNotReady   = errors.New("morsetee: host has no fresh verified report")
	ErrNoPrivateRoute = errors.New("morsetee: attested Morse routes never fall back to Private hosts")
)

type HostTier uint8

const (
	HostTierAttestedTEE HostTier = iota + 1
	HostTierPrivate
)

type HostConfig struct {
	ID       string
	BaseURL  string
	APIKey   string
	Identity attestation.MorseHostIdentity
	Tier     HostTier
}

type HostState interface {
	hostState()
	StateName() string
}

type UnverifiedState struct{}

func (UnverifiedState) hostState()        {}
func (UnverifiedState) StateName() string { return "unverified" }

type HealthyState struct {
	BootKey     attestation.MorseXWingKey
	UsageKey    attestation.MorseUsageKey
	ImageName   string
	BootDigest  [sha256.Size]byte
	ModelDigest [sha256.Size]byte
	Report      []byte
	VerifiedAt  time.Time
	NotAfter    time.Time
	GPUs        []string
}

func (HealthyState) hostState()        {}
func (HealthyState) StateName() string { return "healthy" }

type FailedState struct {
	Err      error
	FailedAt time.Time
}

func (FailedState) hostState()        {}
func (FailedState) StateName() string { return "failed" }

type StaleState struct {
	LastKey   attestation.MorseXWingKey
	ExpiredAt time.Time
}

func (StaleState) hostState()        {}
func (StaleState) StateName() string { return "stale" }

type EventKind string

const (
	EventVerified      EventKind = "morse_tee_verified"
	EventKeyChanged    EventKind = "morse_tee_unexpected_reboot"
	EventReportFailed  EventKind = "morse_tee_report_failed"
	EventStaleReport   EventKind = "morse_tee_report_stale"
	EventNoHealthyHost EventKind = "morse_tee_no_healthy_host"
)

type Event struct {
	Kind         EventKind
	HostID       string
	BootKey      string
	PreviousKey  string
	ImageName    string
	HealthyCount int
	Err          error
	At           time.Time
}

type HostSnapshot struct {
	Config HostConfig
	State  HealthyState
}
