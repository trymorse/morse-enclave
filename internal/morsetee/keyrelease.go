package morsetee

import (
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"morse/backend/internal/attestation"
	"morse/backend/internal/e2ee/ehbp/ehbpclient"
)

const (
	defaultChallengeTTL = 2 * time.Minute
	defaultR2GrantTTL   = 15 * time.Minute
	maxR2GrantTTL       = 30 * time.Minute

	KeyReleaseCallsPerWindow = 6
	KeyReleaseWindow         = time.Minute
)

var (
	ErrCallerUnknown    = errors.New("morsetee: key release caller key is no enrolled host's")
	ErrHostNotEnrolled  = errors.New("morsetee: host is not enrolled for key release")
	ErrChallengeUnknown = errors.New("morsetee: key release nonce is unknown or already consumed")
	ErrChallengeExpired = errors.New("morsetee: key release nonce has expired")
	ErrR2GrantNotRO     = errors.New("morsetee: R2 grant issuer returned a non-read-only or invalid grant")
)

type RateLimitedError struct{ RetryAfter time.Duration }

func (e RateLimitedError) Error() string {
	return fmt.Sprintf("morsetee: host made its key release calls for now; retry after %s", e.RetryAfter)
}

type R2Grant struct {
	AccessKeyID     string    `json:"access_key_id"`
	SecretAccessKey string    `json:"secret_access_key"`
	SessionToken    string    `json:"session_token,omitempty"`
	Bucket          string    `json:"bucket"`
	Prefix          string    `json:"prefix,omitempty"`
	ReadOnly        bool      `json:"read_only"`
	ExpiresAt       time.Time `json:"expires_at"`
}

type R2GrantIssuer interface {
	IssueReadOnly(ctx context.Context, hostID string, ttl time.Duration) (R2Grant, error)
}

type EnrolledHost struct {
	HostID          string
	Enabled         bool
	Identity        attestation.MorseHostIdentity
	CallerKeySHA256 [sha256.Size]byte
	IngressKey      string
	TunnelToken     string
}

type Caller struct{ hostID string }

type Challenge struct {
	HostID    string    `json:"host_id"`
	Nonce     string    `json:"nonce"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

type ReleaseRequest struct {
	Nonce  attestation.Nonce
	Report []byte
}

type ReleaseGrant struct {
	HostID      string    `json:"host_id"`
	BootKey     string    `json:"boot_key"`
	R2Grant     R2Grant   `json:"r2_grant"`
	IngressKey  string    `json:"ingress_key"`
	TunnelToken string    `json:"tunnel_token"`
	IssuedAt    time.Time `json:"issued_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type SealedGrant struct {
	EncapsulatedKey string
	Ciphertext      []byte
}

type VerifyKeyRelease func(ctx context.Context, claim attestation.MorseKeyReleaseClaim, report []byte) (attestation.MorseReport, error)

type KeyReleaseConfig struct {
	Hosts        []EnrolledHost
	Enabled      func() bool
	Now          func() time.Time
	Policy       attestation.Policy
	Pins         func() attestation.MorsePins
	Verify       VerifyKeyRelease
	R2Issuer     R2GrantIssuer
	ChallengeTTL time.Duration
	GrantTTL     time.Duration
	Observe      func(Event)
}

type callWindow struct{ admitted []time.Time }

func (w *callWindow) admit(now time.Time) error {
	for len(w.admitted) > 0 && now.Sub(w.admitted[0]) >= KeyReleaseWindow {
		w.admitted = w.admitted[1:]
	}
	if len(w.admitted) >= KeyReleaseCallsPerWindow {
		return RateLimitedError{RetryAfter: KeyReleaseWindow - now.Sub(w.admitted[0])}
	}
	w.admitted = append(w.admitted, now)
	return nil
}

type releaseHost struct {
	EnrolledHost
	challengeCalls callWindow
	releaseCalls   callWindow
}

type pendingChallenge struct {
	hostID    string
	expiresAt time.Time
}

type KeyReleaseService struct {
	mu           sync.Mutex
	hosts        map[string]*releaseHost
	challenges   map[attestation.Nonce]pendingChallenge
	enabled      func() bool
	now          func() time.Time
	verify       VerifyKeyRelease
	r2Issuer     R2GrantIssuer
	challengeTTL time.Duration
	grantTTL     time.Duration
	observe      func(Event)
}

func NewKeyReleaseService(cfg KeyReleaseConfig) (*KeyReleaseService, error) {
	if cfg.R2Issuer == nil {
		return nil, errors.New("morsetee: key release requires an R2GrantIssuer")
	}
	hosts, err := enrollHosts(cfg.Hosts)
	if err != nil {
		return nil, err
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	enabledFn := cfg.Enabled
	if enabledFn == nil {
		enabledFn = func() bool { return false }
	}
	challengeTTL := cfg.ChallengeTTL
	if challengeTTL <= 0 {
		challengeTTL = defaultChallengeTTL
	}
	grantTTL := cfg.GrantTTL
	if grantTTL <= 0 || grantTTL > maxR2GrantTTL {
		grantTTL = defaultR2GrantTTL
	}
	verifyFn := cfg.Verify
	if verifyFn == nil {
		verifyFn = defaultVerifyKeyRelease(cfg.Policy, cfg.Pins)
	}
	return &KeyReleaseService{
		hosts:        hosts,
		challenges:   make(map[attestation.Nonce]pendingChallenge),
		enabled:      enabledFn,
		now:          nowFn,
		verify:       verifyFn,
		r2Issuer:     cfg.R2Issuer,
		challengeTTL: challengeTTL,
		grantTTL:     grantTTL,
		observe:      cfg.Observe,
	}, nil
}

func enrollHosts(enrolled []EnrolledHost) (map[string]*releaseHost, error) {
	hosts := make(map[string]*releaseHost, len(enrolled))
	launches := make(map[attestation.Register]string, len(enrolled))
	callerKeys := make(map[[sha256.Size]byte]string, len(enrolled))
	for _, h := range enrolled {
		launch, err := checkEnrolledHost(h)
		if err != nil {
			return nil, err
		}
		if _, dup := hosts[h.HostID]; dup {
			return nil, fmt.Errorf("morsetee: duplicate enrolled host %q", h.HostID)
		}
		if other, dup := launches[launch]; dup {
			return nil, fmt.Errorf("morsetee: enrolled hosts %q and %q share one measured identity", other, h.HostID)
		}
		if other, dup := callerKeys[h.CallerKeySHA256]; dup {
			return nil, fmt.Errorf("morsetee: enrolled hosts %q and %q share one caller key", other, h.HostID)
		}
		hosts[h.HostID] = &releaseHost{EnrolledHost: h}
		launches[launch] = h.HostID
		callerKeys[h.CallerKeySHA256] = h.HostID
	}
	return hosts, nil
}

func checkEnrolledHost(h EnrolledHost) (attestation.Register, error) {
	if strings.TrimSpace(h.HostID) == "" {
		return attestation.Register{}, errors.New("morsetee: enrolled host id must not be empty")
	}
	if h.CallerKeySHA256 == ([sha256.Size]byte{}) {
		return attestation.Register{}, fmt.Errorf("morsetee: enrolled host %q has no caller key", h.HostID)
	}
	if h.Identity == nil {
		return attestation.Register{}, fmt.Errorf("morsetee: enrolled host %q has no measured identity", h.HostID)
	}
	launch, err := h.Identity.LaunchRTMR3()
	if err != nil {
		return attestation.Register{}, fmt.Errorf("morsetee: enrolled host %q: %w", h.HostID, err)
	}
	return launch, nil
}

func defaultVerifyKeyRelease(policy attestation.Policy, pinsFn func() attestation.MorsePins) VerifyKeyRelease {
	if pinsFn == nil {
		pinsFn = func() attestation.MorsePins { return attestation.ActiveMorsePins().Pins }
	}
	return func(ctx context.Context, claim attestation.MorseKeyReleaseClaim, report []byte) (attestation.MorseReport, error) {
		return policy.VerifyMorseKeyRelease(ctx, report, claim, pinsFn())
	}
}

func (s *KeyReleaseService) Authenticate(callerKey string) (Caller, error) {
	digest := sha256.Sum256([]byte(callerKey))
	var caller Caller
	for id, h := range s.hosts {
		if subtle.ConstantTimeCompare(digest[:], h.CallerKeySHA256[:]) == 1 {
			caller = Caller{hostID: id}
		}
	}
	if caller == (Caller{}) {
		return Caller{}, ErrCallerUnknown
	}
	return caller, nil
}

func (s *KeyReleaseService) IssueChallenge(caller Caller) (Challenge, error) {
	if !s.enabled() {
		return Challenge{}, ErrDisabled
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	host, err := s.enrolledLocked(caller)
	if err != nil {
		return Challenge{}, err
	}
	if err := host.challengeCalls.admit(now); err != nil {
		return Challenge{}, err
	}
	s.pruneChallengesLocked(now)
	nonce, err := randomNonce()
	if err != nil {
		return Challenge{}, err
	}
	expires := now.Add(s.challengeTTL)
	s.challenges[nonce] = pendingChallenge{hostID: host.HostID, expiresAt: expires}
	return Challenge{
		HostID:    host.HostID,
		Nonce:     nonce.String(),
		IssuedAt:  now,
		ExpiresAt: expires,
	}, nil
}

func (s *KeyReleaseService) Release(ctx context.Context, caller Caller, req ReleaseRequest) (SealedGrant, error) {
	if !s.enabled() {
		return SealedGrant{}, ErrDisabled
	}
	now := s.now()
	host, err := s.admitRelease(caller, now)
	if err != nil {
		return SealedGrant{}, err
	}
	report, err := s.judgeRelease(ctx, host, req, now)
	if err != nil {
		s.emit(Event{Kind: EventReportFailed, HostID: host.HostID, Err: err, At: now})
		return SealedGrant{}, err
	}
	r2Grant, err := s.issueBoundedR2(ctx, host.HostID, now)
	if err != nil {
		return SealedGrant{}, err
	}
	sealed, err := SealGrant(ReleaseGrant{
		HostID:      host.HostID,
		BootKey:     report.EHBPPublicKey.String(),
		R2Grant:     r2Grant,
		IngressKey:  host.IngressKey,
		TunnelToken: host.TunnelToken,
		IssuedAt:    now,
		ExpiresAt:   r2Grant.ExpiresAt,
	}, report.EHBPPublicKey)
	if err != nil {
		return SealedGrant{}, err
	}
	s.emit(Event{
		Kind:      EventVerified,
		HostID:    host.HostID,
		BootKey:   report.EHBPPublicKey.String(),
		ImageName: report.ImageName,
		At:        now,
	})
	return sealed, nil
}

func (s *KeyReleaseService) judgeRelease(ctx context.Context, host EnrolledHost, req ReleaseRequest, now time.Time) (attestation.MorseReport, error) {
	if err := s.consumeChallenge(host.HostID, req.Nonce, now); err != nil {
		return attestation.MorseReport{}, err
	}
	if len(req.Report) == 0 {
		return attestation.MorseReport{}, attestation.ErrMorseReport
	}
	report, err := s.verify(ctx, attestation.MorseKeyReleaseClaim{HostID: host.HostID, Identity: host.Identity, Nonce: req.Nonce}, req.Report)
	if err != nil {
		return attestation.MorseReport{}, err
	}
	if report.EHBPPublicKey == (attestation.MorseXWingKey{}) {
		return attestation.MorseReport{}, attestation.ErrMorseKey
	}
	return report, nil
}

func (s *KeyReleaseService) enrolledLocked(caller Caller) (*releaseHost, error) {
	host, ok := s.hosts[caller.hostID]
	if !ok || !host.Enabled {
		return nil, ErrHostNotEnrolled
	}
	return host, nil
}

func (s *KeyReleaseService) admitRelease(caller Caller, now time.Time) (EnrolledHost, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	host, err := s.enrolledLocked(caller)
	if err != nil {
		return EnrolledHost{}, err
	}
	if err := host.releaseCalls.admit(now); err != nil {
		return EnrolledHost{}, err
	}
	return host.EnrolledHost, nil
}

func (s *KeyReleaseService) consumeChallenge(hostID string, nonce attestation.Nonce, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, ok := s.challenges[nonce]
	if !ok || ch.hostID != hostID {
		return ErrChallengeUnknown
	}
	delete(s.challenges, nonce)
	if !now.Before(ch.expiresAt) {
		return ErrChallengeExpired
	}
	return nil
}

func (s *KeyReleaseService) issueBoundedR2(ctx context.Context, hostID string, now time.Time) (R2Grant, error) {
	grant, err := s.r2Issuer.IssueReadOnly(ctx, hostID, s.grantTTL)
	if err != nil {
		return R2Grant{}, err
	}
	if !grant.ReadOnly || grant.AccessKeyID == "" || grant.SecretAccessKey == "" || grant.Bucket == "" {
		return R2Grant{}, ErrR2GrantNotRO
	}
	if !grant.ExpiresAt.After(now) || grant.ExpiresAt.Sub(now) > maxR2GrantTTL {
		return R2Grant{}, ErrR2GrantNotRO
	}
	return grant, nil
}

func (s *KeyReleaseService) pruneChallengesLocked(now time.Time) {
	for n, ch := range s.challenges {
		if !now.Before(ch.expiresAt) {
			delete(s.challenges, n)
		}
	}
}

func (s *KeyReleaseService) emit(ev Event) {
	if s.observe != nil {
		s.observe(ev)
	}
}

func GrantAAD(hostID string) []byte {
	return []byte(attestation.MorseKeyReleaseVersion + "\x00" + hostID)
}

func SealGrant(grant ReleaseGrant, bootKey attestation.MorseXWingKey) (SealedGrant, error) {
	plain, err := json.Marshal(grant)
	if err != nil {
		return SealedGrant{}, err
	}
	pub, err := hpke.MLKEM768X25519().NewPublicKey(bootKey[:])
	if err != nil {
		return SealedGrant{}, err
	}
	sealed, wire, err := ehbpclient.SealRequestToWithAAD(pub, plain, GrantAAD(grant.HostID))
	if err != nil {
		return SealedGrant{}, err
	}
	return SealedGrant{EncapsulatedKey: sealed.EncapsulatedHex(), Ciphertext: wire}, nil
}
