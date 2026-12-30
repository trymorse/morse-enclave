package morsetee

import (
	"bytes"
	"context"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"morse/backend/internal/attestation"
	"morse/backend/internal/e2ee/ehbp/ehbpclient"
	"morse/backend/internal/strictjson"
)

const (
	defaultChallengeTTL  = 2 * time.Minute
	defaultR2GrantTTL    = 15 * time.Minute
	maxR2GrantTTL        = 30 * time.Minute
	maxPendingChallenges = 256
	maxKeyReleaseBody    = 1 << 20
)

var (
	ErrHostNotEnrolled  = errors.New("morsetee: host is not enrolled for key release")
	ErrChallengeUnknown = errors.New("morsetee: key release nonce is unknown or already consumed")
	ErrChallengeExpired = errors.New("morsetee: key release nonce has expired")
	ErrR2GrantNotRO     = errors.New("morsetee: R2 grant issuer returned a non-read-only or invalid grant")
)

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
	HostID      string
	Enabled     bool
	HostKind    attestation.MorseHostKind
	IngressKey  string
	TunnelToken string
}

type Challenge struct {
	HostID    string    `json:"host_id"`
	Nonce     string    `json:"nonce"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

type ReleaseRequest struct {
	HostID string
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

type KeyReleaseConfig struct {
	Hosts        []EnrolledHost
	Enabled      func() bool
	Now          func() time.Time
	Policy       attestation.Policy
	Pins         func() attestation.MorsePins
	Verify       VerifyReport
	R2Issuer     R2GrantIssuer
	ChallengeTTL time.Duration
	GrantTTL     time.Duration
	Observe      func(Event)
}

type pendingChallenge struct {
	hostID    string
	expiresAt time.Time
}

type KeyReleaseService struct {
	mu           sync.Mutex
	hosts        map[string]EnrolledHost
	challenges   map[attestation.Nonce]pendingChallenge
	enabled      func() bool
	now          func() time.Time
	verify       VerifyReport
	r2Issuer     R2GrantIssuer
	challengeTTL time.Duration
	grantTTL     time.Duration
	observe      func(Event)
}

func NewKeyReleaseService(cfg KeyReleaseConfig) (*KeyReleaseService, error) {
	if cfg.R2Issuer == nil {
		return nil, errors.New("morsetee: key release requires an R2GrantIssuer")
	}
	hosts := make(map[string]EnrolledHost, len(cfg.Hosts))
	for _, h := range cfg.Hosts {
		if strings.TrimSpace(h.HostID) == "" {
			return nil, errors.New("morsetee: enrolled host id must not be empty")
		}
		if _, dup := hosts[h.HostID]; dup {
			return nil, fmt.Errorf("morsetee: duplicate enrolled host %q", h.HostID)
		}
		hosts[h.HostID] = h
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
		verifyFn = defaultVerifyReport(cfg.Policy, cfg.Pins)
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

func (s *KeyReleaseService) IssueChallenge(hostID string) (Challenge, error) {
	if !s.enabled() {
		return Challenge{}, ErrDisabled
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	host, ok := s.hosts[hostID]
	if !ok || !host.Enabled {
		return Challenge{}, ErrHostNotEnrolled
	}
	s.pruneChallengesLocked(now)
	if len(s.challenges) >= maxPendingChallenges {
		return Challenge{}, errors.New("morsetee: too many pending key release challenges")
	}
	nonce, err := randomNonce()
	if err != nil {
		return Challenge{}, err
	}
	expires := now.Add(s.challengeTTL)
	s.challenges[nonce] = pendingChallenge{hostID: hostID, expiresAt: expires}
	return Challenge{
		HostID:    hostID,
		Nonce:     nonce.String(),
		IssuedAt:  now,
		ExpiresAt: expires,
	}, nil
}

func (s *KeyReleaseService) Release(ctx context.Context, req ReleaseRequest) (ReleaseGrant, error) {
	if !s.enabled() {
		return ReleaseGrant{}, ErrDisabled
	}
	now := s.now()
	host, err := s.consumeChallenge(req.HostID, req.Nonce, now)
	if err != nil {
		s.emit(Event{Kind: EventReportFailed, HostID: req.HostID, Err: err, At: now})
		return ReleaseGrant{}, err
	}
	if len(req.Report) == 0 {
		err := attestation.ErrMorseReport
		s.emit(Event{Kind: EventReportFailed, HostID: req.HostID, Err: err, At: now})
		return ReleaseGrant{}, err
	}
	hostCfg := HostConfig{ID: host.HostID, HostKind: host.HostKind, Tier: HostTierAttestedTEE}
	report, err := s.verify(ctx, hostCfg, req.Report, req.Nonce)
	if err != nil {
		s.emit(Event{Kind: EventReportFailed, HostID: req.HostID, Err: err, At: now})
		return ReleaseGrant{}, err
	}
	if report.EHBPPublicKey == (attestation.MorseXWingKey{}) {
		return ReleaseGrant{}, attestation.ErrMorseKey
	}
	r2Grant, err := s.issueBoundedR2(ctx, host.HostID, now)
	if err != nil {
		return ReleaseGrant{}, err
	}
	s.emit(Event{
		Kind:      EventVerified,
		HostID:    host.HostID,
		BootKey:   report.EHBPPublicKey.String(),
		ImageName: report.ImageName,
		At:        now,
	})
	return ReleaseGrant{
		HostID:      host.HostID,
		BootKey:     report.EHBPPublicKey.String(),
		R2Grant:     r2Grant,
		IngressKey:  host.IngressKey,
		TunnelToken: host.TunnelToken,
		IssuedAt:    now,
		ExpiresAt:   r2Grant.ExpiresAt,
	}, nil
}

func (s *KeyReleaseService) consumeChallenge(hostID string, nonce attestation.Nonce, now time.Time) (EnrolledHost, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	host, ok := s.hosts[hostID]
	if !ok || !host.Enabled {
		return EnrolledHost{}, ErrHostNotEnrolled
	}
	ch, ok := s.challenges[nonce]
	if !ok {
		return EnrolledHost{}, ErrChallengeUnknown
	}
	// why: delete unconditionally before checking expiry or host binding so a nonce can never be replayed.
	delete(s.challenges, nonce)
	if ch.hostID != hostID {
		return EnrolledHost{}, ErrChallengeUnknown
	}
	if !now.Before(ch.expiresAt) {
		return EnrolledHost{}, ErrChallengeExpired
	}
	return host, nil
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

func SealGrant(grant ReleaseGrant, bootKey attestation.MorseXWingKey) (encapsulatedHex string, ciphertext []byte, err error) {
	plain, err := json.Marshal(grant)
	if err != nil {
		return "", nil, err
	}
	pub, err := hpke.MLKEM768X25519().NewPublicKey(bootKey[:])
	if err != nil {
		return "", nil, err
	}
	sealed, wire, err := ehbpclient.SealRequestTo(pub, plain)
	if err != nil {
		return "", nil, err
	}
	return sealed.EncapsulatedHex(), wire, nil
}

func (s *KeyReleaseService) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/internal/morse-tee/challenge", s.handleChallenge)
	mux.HandleFunc("POST /v1/internal/morse-tee/release", s.handleRelease)
	return mux
}

func (s *KeyReleaseService) handleChallenge(w http.ResponseWriter, r *http.Request) {
	body, err := readBoundedBody(r.Body)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	var req struct {
		HostID string `json:"host_id"`
	}
	if err := decodeStrictJSON(body, &req); err != nil || strings.TrimSpace(req.HostID) == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	ch, err := s.IssueChallenge(req.HostID)
	if err != nil {
		writeKeyReleaseError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ch)
}

func (s *KeyReleaseService) handleRelease(w http.ResponseWriter, r *http.Request) {
	body, err := readBoundedBody(r.Body)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	var req struct {
		HostID string          `json:"host_id"`
		Nonce  string          `json:"nonce"`
		Report json.RawMessage `json:"report"`
	}
	if err := decodeStrictJSON(body, &req); err != nil || strings.TrimSpace(req.HostID) == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	nonce, err := parseChallengeNonce(req.Nonce)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_nonce")
		return
	}
	grant, err := s.Release(r.Context(), ReleaseRequest{
		HostID: req.HostID,
		Nonce:  nonce,
		Report: slices.Clone(req.Report),
	})
	if err != nil {
		writeKeyReleaseError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, grant)
}

func parseChallengeNonce(raw string) (attestation.Nonce, error) {
	var out attestation.Nonce
	if len(raw) != len(out)*2 || raw != strings.ToLower(raw) {
		return out, ErrChallengeUnknown
	}
	if _, err := hex.Decode(out[:], []byte(raw)); err != nil {
		return out, ErrChallengeUnknown
	}
	return out, nil
}

func readBoundedBody(r io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, maxKeyReleaseBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxKeyReleaseBody {
		return nil, errors.New("body too large")
	}
	return body, nil
}

func decodeStrictJSON(raw []byte, into any) error {
	if err := strictjson.UniqueKeys(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func writeKeyReleaseError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrDisabled):
		writeJSONError(w, http.StatusServiceUnavailable, "morse_tee_disabled")
	case errors.Is(err, ErrHostNotEnrolled):
		writeJSONError(w, http.StatusForbidden, "host_not_enrolled")
	case errors.Is(err, ErrChallengeUnknown), errors.Is(err, ErrChallengeExpired):
		writeJSONError(w, http.StatusUnauthorized, "invalid_or_expired_nonce")
	default:
		writeJSONError(w, http.StatusForbidden, "attestation_failed")
	}
}

func writeJSONError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
	}{Error: code})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
