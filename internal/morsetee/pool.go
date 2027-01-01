package morsetee

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"morse/backend/internal/attestation"
	"morse/backend/internal/upstream"
)

const (
	defaultReportTTL    = 15 * time.Minute
	defaultPollEvery    = 2 * time.Minute
	maxAttestReplyBytes = 1 << 20
	replyKeptFor        = 10 * time.Minute
	replyKeptMost       = 1 << 16
)

type FetchReport func(ctx context.Context, host HostConfig, nonce attestation.Nonce) ([]byte, error)

type VerifyReport func(ctx context.Context, host HostConfig, report []byte, nonce attestation.Nonce) (attestation.MorseReport, error)

type PoolConfig struct {
	Hosts     []HostConfig
	Enabled   func() bool
	Now       func() time.Time
	HTTP      *http.Client
	Policy    attestation.Policy
	Pins      func() attestation.MorsePins
	Fetch     FetchReport
	Verify    VerifyReport
	Observe   func(Event)
	ReportTTL time.Duration
	PollEvery time.Duration
}

type hostEntry struct {
	cfg     HostConfig
	state   HostState
	lastKey *attestation.MorseXWingKey
}

type keptReplyHost struct {
	reply [sha256.Size]byte
	at    time.Time
}

type Pool struct {
	mu            sync.Mutex
	order         []string
	hosts         map[string]*hostEntry
	byKey         map[[sha256.Size]byte]string
	replies       map[[sha256.Size]byte]string
	oldestReplies []keptReplyHost
	cursor        uint64
	enabled       func() bool
	now           func() time.Time
	fetch         FetchReport
	verify        VerifyReport
	checkListed   func(attestation.MorseHostIdentity) error
	observe       func(Event)
	reportTTL     time.Duration
	pollEvery     time.Duration
	wake          chan struct{}
	closed        atomic.Bool
}

func NewPool(cfg PoolConfig) (*Pool, error) {
	if err := validatePoolHosts(cfg.Hosts); err != nil {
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
	ttl := cfg.ReportTTL
	if ttl <= 0 {
		ttl = defaultReportTTL
	}
	poll := cfg.PollEvery
	if poll <= 0 {
		poll = defaultPollEvery
	}
	fetchFn := cfg.Fetch
	if fetchFn == nil {
		fetchFn = defaultFetchReport(cfg.HTTP)
	}
	verifyFn, checkListed := cfg.Verify, func(attestation.MorseHostIdentity) error { return nil }
	if verifyFn == nil {
		pins := cfg.Pins
		if pins == nil {
			pins = func() attestation.MorsePins { return attestation.ActiveMorsePins().Pins }
		}
		verifyFn = defaultVerifyReport(cfg.Policy, pins)
		checkListed = func(identity attestation.MorseHostIdentity) error { return pins().CheckLaunchListed(identity) }
	}
	p := &Pool{
		order:       make([]string, 0, len(cfg.Hosts)),
		hosts:       make(map[string]*hostEntry, len(cfg.Hosts)),
		byKey:       make(map[[sha256.Size]byte]string, len(cfg.Hosts)),
		replies:     make(map[[sha256.Size]byte]string),
		enabled:     enabledFn,
		now:         nowFn,
		fetch:       fetchFn,
		verify:      verifyFn,
		checkListed: checkListed,
		observe:     cfg.Observe,
		reportTTL:   ttl,
		pollEvery:   poll,
		wake:        make(chan struct{}, 1),
	}
	for _, h := range cfg.Hosts {
		p.order = append(p.order, h.ID)
		p.hosts[h.ID] = &hostEntry{cfg: h, state: UnverifiedState{}}
	}
	return p, nil
}

func validatePoolHosts(hosts []HostConfig) error {
	seen := make(map[string]bool, len(hosts))
	launches := make(launchOwners, len(hosts))
	for _, h := range hosts {
		if strings.TrimSpace(h.ID) == "" {
			return errors.New("morsetee: host id must not be empty")
		}
		if seen[h.ID] {
			return fmt.Errorf("morsetee: duplicate host id %q", h.ID)
		}
		// why: an attested Morse pool must never hold a Private host, preventing accidental downgrade.
		if h.Tier == HostTierPrivate {
			return fmt.Errorf("%w: host %q is marked Private", ErrNoPrivateRoute, h.ID)
		}
		if err := launches.claim(h.ID, h.Identity); err != nil {
			return err
		}
		seen[h.ID] = true
	}
	return nil
}

func defaultFetchReport(client *http.Client) FetchReport {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return func(ctx context.Context, host HostConfig, nonce attestation.Nonce) ([]byte, error) {
		payload, err := json.Marshal(struct {
			Nonce string `json:"nonce"`
		}{Nonce: nonce.String()})
		if err != nil {
			return nil, err
		}
		endpoint := strings.TrimRight(host.BaseURL, "/") + "/v1/attestation"
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		if host.APIKey != "" {
			req.Header.Set("Authorization", "Bearer "+host.APIKey)
		}
		resp, err := upstream.Do(client, req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxAttestReplyBytes+1))
		if err != nil {
			return nil, err
		}
		if len(body) > maxAttestReplyBytes {
			return nil, errors.New("morsetee: attestation response exceeded size limit")
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("morsetee: attestation HTTP %d", resp.StatusCode)
		}
		return body, nil
	}
}

func defaultVerifyReport(policy attestation.Policy, pinsFn func() attestation.MorsePins) VerifyReport {
	return func(ctx context.Context, host HostConfig, report []byte, nonce attestation.Nonce) (attestation.MorseReport, error) {
		pins, err := pinsFn().ForHost(host.Identity)
		if err != nil {
			return attestation.MorseReport{}, err
		}
		return policy.VerifyMorse(ctx, report, nonce, pins)
	}
}

func (p *Pool) Run(ctx context.Context) {
	ticker := time.NewTicker(p.pollEvery)
	defer ticker.Stop()
	p.VerifyAll(ctx)
	for {
		select {
		case <-ctx.Done():
			p.closed.Store(true)
			return
		case <-p.wake:
			p.VerifyAll(ctx)
		case <-ticker.C:
			p.VerifyAll(ctx)
		}
	}
}

func (p *Pool) Wake() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *Pool) VerifyAll(ctx context.Context) {
	p.mu.Lock()
	ids := slices.Clone(p.order)
	p.mu.Unlock()
	for _, id := range ids {
		_ = p.VerifyHost(ctx, id)
	}
}

func (p *Pool) VerifyHost(ctx context.Context, hostID string) error {
	cfg, err := p.hostConfig(hostID)
	if err != nil {
		return err
	}
	if cfg.Tier == HostTierPrivate {
		return ErrNoPrivateRoute
	}
	nonce, err := randomNonce()
	if err != nil {
		return err
	}
	raw, err := p.fetch(ctx, cfg, nonce)
	if err != nil {
		p.recordFailure(hostID, err)
		return err
	}
	report, err := p.verify(ctx, cfg, raw, nonce)
	if err != nil {
		p.recordFailure(hostID, err)
		return err
	}
	p.recordHealthy(hostID, raw, report)
	return nil
}

func (p *Pool) hostConfig(hostID string) (HostConfig, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	entry, ok := p.hosts[hostID]
	if !ok {
		return HostConfig{}, fmt.Errorf("%w: %s", ErrUnknownHost, hostID)
	}
	return entry.cfg, nil
}

func (p *Pool) recordHealthy(hostID string, raw []byte, report attestation.MorseReport) {
	now := p.now()
	notAfter := now.Add(p.reportTTL)
	if !report.Endpoint.NotAfter.IsZero() && report.Endpoint.NotAfter.Before(notAfter) {
		notAfter = report.Endpoint.NotAfter
	}
	var events []Event
	p.mu.Lock()
	entry := p.hosts[hostID]
	var prevKeyHex string
	if entry.lastKey != nil && *entry.lastKey != report.EHBPPublicKey {
		delete(p.byKey, entry.lastKey.Digest())
		prevKeyHex = entry.lastKey.String()
	}
	keyCopy := report.EHBPPublicKey
	entry.lastKey = &keyCopy
	entry.state = HealthyState{
		BootKey:     report.EHBPPublicKey,
		UsageKey:    report.UsageKey,
		ImageName:   report.ImageName,
		BootDigest:  report.BootDigest,
		ModelDigest: report.ModelDigest,
		Report:      slices.Clone(raw),
		VerifiedAt:  now,
		NotAfter:    notAfter,
		GPUs:        slices.Clone(report.GPUs),
	}
	p.byKey[report.EHBPPublicKey.Digest()] = hostID
	healthy := p.healthyCountLocked(now)
	p.mu.Unlock()

	if prevKeyHex != "" {
		events = append(events, Event{
			Kind:         EventKeyChanged,
			HostID:       hostID,
			BootKey:      report.EHBPPublicKey.String(),
			PreviousKey:  prevKeyHex,
			ImageName:    report.ImageName,
			HealthyCount: healthy,
			At:           now,
		})
	}
	events = append(events, Event{
		Kind:         EventVerified,
		HostID:       hostID,
		BootKey:      report.EHBPPublicKey.String(),
		ImageName:    report.ImageName,
		HealthyCount: healthy,
		At:           now,
	})
	p.emit(events...)
}

func (p *Pool) recordFailure(hostID string, cause error) {
	now := p.now()
	p.mu.Lock()
	entry := p.hosts[hostID]
	if h, ok := entry.state.(HealthyState); ok {
		delete(p.byKey, h.BootKey.Digest())
	}
	entry.state = FailedState{Err: cause, FailedAt: now}
	healthy := p.healthyCountLocked(now)
	p.mu.Unlock()

	events := []Event{{
		Kind:         EventReportFailed,
		HostID:       hostID,
		HealthyCount: healthy,
		Err:          cause,
		At:           now,
	}}
	if healthy == 0 {
		events = append(events, Event{
			Kind:         EventNoHealthyHost,
			HostID:       hostID,
			HealthyCount: 0,
			Err:          cause,
			At:           now,
		})
	}
	p.emit(events...)
}

// why: a host can stall its next report check, so one whose launch left the shared list loses its place here too.
func (p *Pool) evictLocked(now time.Time) []Event {
	var events []Event
	for _, id := range p.order {
		entry := p.hosts[id]
		h, ok := entry.state.(HealthyState)
		if !ok {
			continue
		}
		evicted := Event{HostID: id, PreviousKey: h.BootKey.String(), At: now}
		if err := p.checkListed(entry.cfg.Identity); err != nil {
			entry.state = FailedState{Err: err, FailedAt: now}
			evicted.Kind, evicted.Err = EventReportFailed, err
		} else if !now.Before(h.NotAfter) {
			entry.state = StaleState{LastKey: h.BootKey, ExpiredAt: h.NotAfter}
			evicted.Kind = EventStaleReport
		} else {
			continue
		}
		delete(p.byKey, h.BootKey.Digest())
		events = append(events, evicted)
	}
	if len(events) == 0 {
		return nil
	}
	healthy, last := p.healthyCountLocked(now), events[len(events)-1]
	for i := range events {
		events[i].HealthyCount = healthy
	}
	if healthy == 0 {
		events = append(events, Event{
			Kind:         EventNoHealthyHost,
			HostID:       last.HostID,
			HealthyCount: 0,
			Err:          last.Err,
			At:           now,
		})
	}
	return events
}

func (p *Pool) healthyCountLocked(now time.Time) int {
	count := 0
	for _, id := range p.order {
		h, ok := p.hosts[id].state.(HealthyState)
		if ok && now.Before(h.NotAfter) {
			count++
		}
	}
	return count
}

func (p *Pool) Pick() (HostSnapshot, error) {
	if !p.enabled() {
		return HostSnapshot{}, ErrDisabled
	}
	now := p.now()
	p.mu.Lock()
	evicted := p.evictLocked(now)
	healthy := make([]HostSnapshot, 0, len(p.order))
	for _, id := range p.order {
		entry := p.hosts[id]
		if entry.cfg.Tier == HostTierPrivate {
			continue
		}
		h, ok := entry.state.(HealthyState)
		if ok && now.Before(h.NotAfter) {
			healthy = append(healthy, HostSnapshot{Config: entry.cfg, State: h})
		}
	}
	var chosen HostSnapshot
	if len(healthy) > 0 {
		idx := p.cursor % uint64(len(healthy))
		p.cursor++
		chosen = healthy[idx]
	}
	p.mu.Unlock()
	p.emit(evicted...)
	if len(healthy) == 0 {
		return HostSnapshot{}, ErrNoHealthyHost
	}
	return chosen, nil
}

func (p *Pool) PickByKey(key [sha256.Size]byte) (HostSnapshot, error) {
	if !p.enabled() {
		return HostSnapshot{}, ErrDisabled
	}
	now := p.now()
	p.mu.Lock()
	evicted := p.evictLocked(now)
	id, ok := p.byKey[key]
	var snap HostSnapshot
	var found bool
	if ok {
		entry := p.hosts[id]
		if h, isHealthy := entry.state.(HealthyState); isHealthy && entry.cfg.Tier != HostTierPrivate && now.Before(h.NotAfter) && h.BootKey.Digest() == key {
			snap = HostSnapshot{Config: entry.cfg, State: h}
			found = true
		}
	}
	p.mu.Unlock()
	p.emit(evicted...)
	if !found {
		return HostSnapshot{}, ErrKeyNotFound
	}
	return snap, nil
}

func (p *Pool) RefreshAfterKeyChange(ctx context.Context, hostID string, rejected []byte) ([]byte, error) {
	if !p.enabled() {
		return nil, ErrDisabled
	}
	if err := p.VerifyHost(ctx, hostID); err != nil {
		return nil, err
	}
	now := p.now()
	p.mu.Lock()
	evicted := p.evictLocked(now)
	h, ok := p.hosts[hostID].state.(HealthyState)
	p.mu.Unlock()
	p.emit(evicted...)
	if !ok || !now.Before(h.NotAfter) {
		return nil, ErrHostNotReady
	}
	if bytes.Equal(h.BootKey[:], rejected) {
		return nil, errors.New("morsetee: host re-attested with the same rejected boot key")
	}
	return slices.Clone(h.BootKey[:]), nil
}

func (p *Pool) Ready() bool {
	if !p.enabled() {
		return false
	}
	now := p.now()
	p.mu.Lock()
	evicted := p.evictLocked(now)
	count := p.healthyCountLocked(now)
	p.mu.Unlock()
	p.emit(evicted...)
	return count > 0
}

func (p *Pool) HealthyHosts() []HostSnapshot {
	if !p.enabled() {
		return nil
	}
	now := p.now()
	p.mu.Lock()
	evicted := p.evictLocked(now)
	out := make([]HostSnapshot, 0, len(p.order))
	for _, id := range p.order {
		entry := p.hosts[id]
		if h, ok := entry.state.(HealthyState); ok && now.Before(h.NotAfter) {
			out = append(out, HostSnapshot{Config: entry.cfg, State: h})
		}
	}
	p.mu.Unlock()
	p.emit(evicted...)
	return out
}

func (p *Pool) RememberReply(reply [sha256.Size]byte, hostID string) {
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	drop := 0
	for _, k := range p.oldestReplies {
		if now.Sub(k.at) < replyKeptFor && len(p.oldestReplies)-drop < replyKeptMost {
			break
		}
		delete(p.replies, k.reply)
		drop++
	}
	p.oldestReplies = append(p.oldestReplies[drop:], keptReplyHost{reply: reply, at: now})
	p.replies[reply] = hostID
}

func (p *Pool) ReceiptHosts(reply [sha256.Size]byte) []HostConfig {
	if !p.enabled() {
		return nil
	}
	now := p.now()
	p.mu.Lock()
	evicted := p.evictLocked(now)
	out := make([]HostConfig, 0, len(p.order))
	seen := make(map[string]bool, len(p.order))
	if id, ok := p.replies[reply]; ok {
		if entry, exists := p.hosts[id]; exists && entry.cfg.Tier != HostTierPrivate {
			out = append(out, entry.cfg)
			seen[id] = true
		}
	}
	for _, id := range p.order {
		if seen[id] {
			continue
		}
		entry := p.hosts[id]
		if h, ok := entry.state.(HealthyState); ok && entry.cfg.Tier != HostTierPrivate && now.Before(h.NotAfter) {
			out = append(out, entry.cfg)
		}
	}
	p.mu.Unlock()
	p.emit(evicted...)
	return out
}

func (p *Pool) StateOf(hostID string) (HostState, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	entry, ok := p.hosts[hostID]
	if !ok {
		return nil, false
	}
	return entry.state, true
}

func (p *Pool) emit(events ...Event) {
	if p.observe == nil {
		return
	}
	for _, ev := range events {
		p.observe(ev)
	}
}

func randomNonce() (attestation.Nonce, error) {
	var n attestation.Nonce
	if _, err := rand.Read(n[:]); err != nil {
		return attestation.Nonce{}, err
	}
	return n, nil
}
