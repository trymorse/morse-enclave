package phala

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/attestation"
	"morse/backend/internal/upstream"
)

// why: the enclave image fixes the setting, so the host cannot change it at run time.
type ServerCheck string

const (
	CheckLog     ServerCheck = "log"
	CheckEnforce ServerCheck = "enforce"
)

func ParseServerCheck(s string) (ServerCheck, error) {
	switch m := ServerCheck(s); m {
	case "":
		return CheckLog, nil
	case CheckLog, CheckEnforce:
		return m, nil
	}
	return "", fmt.Errorf("phala server check %q is not log or enforce", s)
}

// why: refusals carry the names the devices' rule gives them (web/src/lib/e2ee/phala/upstream/serving.ts), except
// fetch_failed and audit_unjudged, which only the enclave meets: a record it could not fetch, and Intel's collateral
// out of reach.
type Cause string

const (
	Serves          Cause = "serves"
	AuditFailed     Cause = "audit_failed"
	AuditUnjudged   Cause = "audit_unjudged"
	GPUUnreachable  Cause = "gpu_unreachable"
	GPUUnverified   Cause = "gpu_unverified"
	TCBNotUpToDate  Cause = "tcb_not_up_to_date"
	OSImageUnpinned Cause = "os_image_unpinned"
	FetchFailed     Cause = "fetch_failed"
)

func (c Cause) retried() bool {
	switch c {
	case FetchFailed, GPUUnreachable, AuditUnjudged:
		return true
	case Serves, AuditFailed, GPUUnverified, TCBNotUpToDate, OSImageUnpinned:
		return false
	}
	panic(fmt.Sprintf("phala: unknown cause %q", string(c)))
}

// why: the rule chosen for sealed chats on the MORS-573 card: Intel's quote binds the record's TLS key, NVIDIA
// verified its GPUs, its firmware is up to date and its system image is listed.
type Rules struct{ Policy attestation.Policy }

// why: a signed vendor release can replace the image list while a server is judged, so a judgment names the hardware
// boot measurements and OS image hash the server runs, and the list is read as its verdict is kept.
type Judgment struct {
	Cause Cause
	OS    attestation.OSMeasurement
}

func (j Judgment) On(images []attestation.OSImage) Cause {
	if j.Cause == Serves && !attestation.ListsOSMeasurement(images, j.OS) {
		return OSImageUnpinned
	}
	return j.Cause
}

// why: the verifier records firmware status and does not refuse on it, so the rule does.
func (r Rules) Judge(ctx context.Context, id string, record []byte) Judgment {
	session, err := r.Policy.VerifyCheckedPhalaSession(ctx, id, record)
	switch {
	case errors.Is(err, attestation.ErrGPUService):
		return Judgment{Cause: GPUUnreachable}
	case attestation.Unjudged(err):
		return Judgment{Cause: AuditUnjudged}
	case errors.Is(err, attestation.ErrGPU):
		return Judgment{Cause: GPUUnverified}
	case err != nil:
		return Judgment{Cause: AuditFailed}
	}
	return Rule(session)
}

func Rule(session attestation.PhalaDirectSession) Judgment {
	if session.TCB.Status != attestation.TCBUpToDate {
		return Judgment{Cause: TCBNotUpToDate}
	}
	return Judgment{Cause: Serves, OS: session.OSMeasurement}
}

type Judged struct {
	Mode    ServerCheck
	Model   string
	Session string
	Cause   Cause
}

type Unserved struct {
	Mode   ServerCheck
	Model  string
	Listed int
	Causes map[Cause]int
}

type Watch struct {
	Mode       ServerCheck
	Judge      func(ctx context.Context, id string, record []byte) Judgment
	Images     func() []attestation.OSImage
	OnJudged   func(Judged)
	OnUnserved func(Unserved)
	Now        func() time.Time
}

const (
	// why: a passing server keeps its pin until its session leaves the listing, so this bounds how long a new
	// session waits to be judged and an unserved model waits for its alarm, not how long a verdict holds.
	refreshEvery = 2 * time.Minute
	// why: a record is up to 1 MB and NVIDIA's verdict takes a few hundred milliseconds, so a few at once keeps
	// a refresh after a fleet-wide session change short without a burst at the gateway.
	judgingAtOnce = 4
	judgeTimeout  = 30 * time.Second
	// why: a request that finds no passing server judges again only the ones whose answer is this old, so an
	// NVIDIA outage costs a request at most one wait a minute.
	retryAfter = time.Minute
)

// why: it reads as an unattested endpoint, so a model's next TEE endpoint is tried.
var ErrUnserved = fmt.Errorf("%w: %w: phala: no listed server Phala runs passed the model-server check", upstream.ErrNotSent, apierr.ErrUnattested)

type verdict struct {
	model    string
	cause    Cause
	os       attestation.OSMeasurement
	at       time.Time
	reported bool
}

// why: a session id is the SHA-256 of its record, which the verifier recomputes, so a verdict holds until the id
// leaves the listing; a cause where someone did not answer is judged again, and Rejudge drops what a new image list changes.
type Checker struct {
	Watch
	records  Gateway
	slots    chan struct{}
	fallback chan struct{}
	now      func() time.Time
	mu       sync.Mutex
	verdicts map[string]verdict
	judging  map[string]chan struct{}
	routes   map[string]*pins
}

// why: records need no attested TLS: the verifier checks each record against its own quote.
func NewChecker(w Watch, records Gateway) *Checker {
	now := w.Now
	if now == nil {
		now = time.Now
	}
	return &Checker{Watch: w, records: records, slots: make(chan struct{}, judgingAtOnce), fallback: make(chan struct{}, 1), now: now, verdicts: map[string]verdict{}, judging: map[string]chan struct{}{}, routes: map[string]*pins{}}
}

// why: a model's checked routes share one listing, so no route judges again what another already judged.
func (c *Checker) listing(model string, gateway Gateway) *pins {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.routes[model]
	if !ok {
		p = &pins{gateway: gateway, model: model, check: c}
		c.routes[model] = p
	}
	return p
}

// why: verdicts and alarms are logged here alone, never from a request: a line timed to a request would tell the host
// which model it asked for.
func (c *Checker) Run(ctx context.Context) {
	tick := time.NewTicker(refreshEvery)
	defer tick.Stop()
	for {
		c.Refresh(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// why: a model whose listing fails keeps its verdicts, so a gateway error neither forgets them nor rings the alarm.
func (c *Checker) Refresh(ctx context.Context) {
	c.mu.Lock()
	routes := slices.Collect(maps.Values(c.routes))
	c.mu.Unlock()
	slices.SortFunc(routes, func(a, b *pins) int { return cmp.Compare(a.model, b.model) })
	for _, p := range routes {
		now, err := p.listed(ctx, true)
		if ctx.Err() != nil {
			return
		}
		// why: a listing the gateway did not answer says nothing about its servers, so the verdicts stay for the
		// next refresh rather than be judged again, and the gateway's own checks report it.
		if err != nil {
			continue
		}
		c.forgetUnlisted(p.model, now.own)
		c.judgeAll(ctx, p.model, c.due(now.own))
		c.report(p.model, now.own)
	}
}

func (c *Checker) report(model string, listed []string) {
	c.mu.Lock()
	var judged []Judged
	for _, id := range slices.Sorted(maps.Keys(c.verdicts)) {
		v := c.verdicts[id]
		if v.model != model || v.reported {
			continue
		}
		v.reported = true
		c.verdicts[id] = v
		judged = append(judged, Judged{Mode: c.Mode, Model: model, Session: id, Cause: v.cause})
	}
	causes := map[Cause]int{}
	for _, id := range listed {
		if v, ok := c.verdicts[id]; ok {
			causes[v.cause]++
		}
	}
	c.mu.Unlock()
	for _, j := range judged {
		if c.OnJudged != nil {
			c.OnJudged(j)
		}
	}
	if causes[Serves] == 0 && c.OnUnserved != nil {
		c.OnUnserved(Unserved{Mode: c.Mode, Model: model, Listed: len(listed), Causes: causes})
	}
}

// why: only Refresh, which reads the listing afresh, forgets verdicts, so a request's kept listing never drops what
// Refresh just judged.
func (c *Checker) admit(ctx context.Context, model string, listed []string) ([]string, error) {
	switch c.Mode {
	case CheckLog:
		return listed, nil
	case CheckEnforce:
		return c.enforce(ctx, model, listed)
	}
	panic(fmt.Sprintf("phala: unknown server check %q", string(c.Mode)))
}

func (c *Checker) enforce(ctx context.Context, model string, listed []string) ([]string, error) {
	if passing := c.passing(listed); len(passing) > 0 {
		return passing, nil
	}
	c.judgeAll(ctx, model, c.due(listed))
	if passing := c.passing(listed); len(passing) > 0 {
		return passing, nil
	}
	return nil, ErrUnserved
}

func (c *Checker) passing(listed []string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(listed), func(id string) bool { return c.verdicts[id].cause != Serves })
}

func (c *Checker) due(listed []string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	return slices.DeleteFunc(slices.Clone(listed), func(id string) bool {
		v, ok := c.verdicts[id]
		return ok && (!v.cause.retried() || now.Sub(v.at) < retryAfter)
	})
}

// why: a verdict is never retried by itself for its system image, and a signed vendor release may since have listed a
// refused server's image or dropped a passing one's, so both are judged against the list now in force.
func (c *Checker) Rejudge() {
	c.mu.Lock()
	defer c.mu.Unlock()
	images := c.Images()
	maps.DeleteFunc(c.verdicts, func(_ string, v verdict) bool {
		return v.cause == OSImageUnpinned || v.cause == Serves && !attestation.ListsOSMeasurement(images, v.os)
	})
}

func (c *Checker) forgetUnlisted(model string, listed []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	maps.DeleteFunc(c.verdicts, func(id string, v verdict) bool { return v.model == model && !slices.Contains(listed, id) })
}

// why: each judgment runs apart from every caller, the one that started it included, so an id being judged is waited
// for, not fetched again, and each caller leaves on its own context.
func (c *Checker) judgeAll(ctx context.Context, model string, ids []string) {
	var wg sync.WaitGroup
	for _, id := range ids {
		c.mu.Lock()
		running, ok := c.judging[id]
		if !ok {
			running = make(chan struct{})
			c.judging[id] = running
			go c.judge(ctx, model, id, running)
		}
		c.mu.Unlock()
		wg.Go(func() {
			select {
			case <-running:
			case <-ctx.Done():
			}
		})
	}
	wg.Wait()
}

// why: a judgment outlives the request that started it, since others may wait on it and a verdict dropped with
// one chat's cancellation would refuse them all.
func (c *Checker) judge(ctx context.Context, model, id string, done chan struct{}) {
	ctx = context.WithoutCancel(ctx)
	defer func() {
		c.mu.Lock()
		delete(c.judging, id)
		c.mu.Unlock()
		close(done)
	}()
	c.slots <- struct{}{}
	defer func() { <-c.slots }()
	// why: the call clock times one request, and a judgment made on it would claim its time from the chat.
	judging, cancel := context.WithTimeout(upstream.WithCallClock(ctx, nil), judgeTimeout)
	defer cancel()
	judged := c.judgeRecord(judging, model, id)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.verdicts[id] = verdict{model: model, cause: judged.On(c.Images()), os: judged.OS, at: c.now()}
}

func (c *Checker) listedBy(model string) (Gateway, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.routes[model]
	if !ok {
		return Gateway{}, false
	}
	return p.gateway, true
}

// why: while Phala replaces its gateway, two run at once and hold different sessions, and a kept connection
// stays with the one it opened to. Asking one at a time over the client that read the list reuses the
// connection that just listed the sessions instead of spilling onto an older idle connection in the same pool.
func (c *Checker) sessionFromList(ctx context.Context, gw Gateway, id string) ([]byte, error) {
	select {
	case c.fallback <- struct{}{}:
		defer func() { <-c.fallback }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return gw.Session(ctx, id)
}

// why: a verdict keeps its cause alone, since an error's text can carry what a host answered and a log line
// names only the fixed vocabulary.
func (c *Checker) judgeRecord(ctx context.Context, model, id string) Judgment {
	record, err := c.records.Session(ctx, id)
	if err != nil && ctx.Err() == nil {
		if gw, ok := c.listedBy(model); ok {
			record, err = c.sessionFromList(ctx, gw, id)
		}
	}
	if err != nil {
		return Judgment{Cause: FetchFailed}
	}
	return c.Judge(ctx, id, record)
}
