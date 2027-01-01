package tinfoil

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/upstream"
)

const (
	// why: the gate verifies the router every 10 minutes and the list is read after each; three missed reads, as
	// the gate's own outage window allows three missed verifications, and the route stops sending.
	listFor = 30 * time.Minute
	// why: a list read waits on the gate's first verification at start, which takes a few seconds.
	unreadRetry   = 5 * time.Second
	readBackstop  = 10 * time.Minute
	readTimeout   = 30 * time.Second
	unlistedEvery = time.Minute
	// why: a burst of replies from one unlisted enclave needs one re-read, not one each; a check that finds the
	// queue full is dropped.
	checkQueue = 64
)

//
//sumtype:decl
type ListEvent interface{ listEvent() }

type ListRead struct {
	Version   string
	Model     string
	Project   string
	Tag       string
	Revision  string
	Enclaves  int
	Admission Admission
}

type ListFailed struct{ Err error }

type EnclavesUnlisted struct {
	Model   string
	Enclave string
	Count   int
}

func (ListRead) listEvent()         {}
func (ListFailed) listEvent()       {}
func (EnclavesUnlisted) listEvent() {}

type ListConfig struct {
	BaseURL  string
	Client   *http.Client
	Projects map[string]string
	Now      func() time.Time
	Observe  func(ListEvent)
}

type List struct {
	endpoint upstream.Endpoint
	projects map[string]string
	now      func() time.Time
	observe  func(ListEvent)

	latest   atomic.Pointer[read]
	reads    atomic.Uint64
	verified chan struct{}
	checks   chan check

	mu       sync.Mutex
	models   map[string]bool
	unlisted map[replied]int
}

type read struct {
	manifest Manifest
	at       time.Time
	n        uint64
}

type check struct {
	replied
	afterRead uint64
}

type replied struct{ model, enclave string }

func NewList(c ListConfig) *List {
	now := c.Now
	if now == nil {
		now = time.Now
	}
	observe := c.Observe
	if observe == nil {
		observe = func(ListEvent) {}
	}
	return &List{
		endpoint: upstream.Objects(c.BaseURL, "", c.Client),
		projects: c.Projects,
		now:      now,
		observe:  observe,
		verified: make(chan struct{}, 1),
		checks:   make(chan check, checkQueue),
		models:   map[string]bool{},
		unlisted: map[replied]int{},
	}
}

func (l *List) Verified() {
	select {
	case l.verified <- struct{}{}:
	default:
	}
}

func (l *List) Read(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	raw, err := l.endpoint.Object(ctx, ListPath, maxList)
	if err != nil {
		return fmt.Errorf("tinfoil: %s: %w", ListPath, err)
	}
	m, err := ParseManifest(raw)
	if err != nil {
		return err
	}
	at := l.now()
	l.latest.Store(&read{manifest: m, at: at, n: l.reads.Add(1)})
	l.mu.Lock()
	models := slices.Sorted(maps.Keys(l.models))
	l.mu.Unlock()
	for _, model := range models {
		listing := m.Models[model]
		l.observe(ListRead{Version: m.Version, Model: model, Project: listing.Project, Tag: listing.Tag, Revision: listing.Revision,
			Enclaves: listing.Live(at), Admission: l.admit(model, at)})
	}
	return nil
}

func (l *List) Admit(model string) Admission { return l.admit(model, l.now()) }

func (l *List) admit(model string, now time.Time) Admission {
	project, pinned := l.projects[model]
	if !pinned {
		return Unpinned
	}
	r := l.latest.Load()
	if r == nil || now.Sub(r.at) >= listFor {
		return Unread
	}
	return r.manifest.Admit(model, project, now)
}

func (l *List) lists(c replied, now time.Time) bool {
	r := l.latest.Load()
	return r != nil && r.manifest.Models[c.model].Lists(c.enclave, now)
}

func (l *List) Run(ctx context.Context) {
	backstop := time.NewTimer(0)
	defer backstop.Stop()
	tick := time.NewTicker(unlistedEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-l.verified:
			backstop.Reset(l.readNow(ctx))
		case <-backstop.C:
			backstop.Reset(l.readNow(ctx))
		case c := <-l.checks:
			l.recheck(ctx, c)
		case <-tick.C:
			l.report()
		}
	}
}

func (l *List) readNow(ctx context.Context) time.Duration {
	err := l.Read(ctx)
	switch {
	case err == nil:
		return readBackstop
	case errors.Is(err, apierr.ErrUnattested):
		return unreadRetry
	}
	l.observe(ListFailed{Err: err})
	return unreadRetry
}

func (l *List) Settle(ctx context.Context) {
	for {
		select {
		case c := <-l.checks:
			l.recheck(ctx, c)
		default:
			l.report()
			return
		}
	}
}

func (l *List) recheck(ctx context.Context, c check) {
	if r := l.latest.Load(); r == nil || r.n <= c.afterRead {
		if err := l.Read(ctx); err != nil {
			l.observe(ListFailed{Err: err})
		}
	}
	if l.lists(c.replied, l.now()) {
		return
	}
	l.mu.Lock()
	l.unlisted[c.replied]++
	l.mu.Unlock()
}

func (l *List) report() {
	l.mu.Lock()
	counted := l.unlisted
	l.unlisted = map[replied]int{}
	l.mu.Unlock()
	for _, c := range slices.SortedFunc(maps.Keys(counted), func(a, b replied) int {
		return cmp.Or(cmp.Compare(a.model, b.model), cmp.Compare(a.enclave, b.enclave))
	}) {
		l.observe(EnclavesUnlisted{Model: c.model, Enclave: c.enclave, Count: counted[c]})
	}
}

func (l *List) Client(pinned *http.Client, model string) *http.Client {
	l.mu.Lock()
	l.models[model] = true
	l.mu.Unlock()
	c := *pinned
	c.Transport = guarded{list: l, next: pinned.Transport, model: model}
	return &c
}

var _ upstream.Patient = guarded{}

type guarded struct {
	list  *List
	next  http.RoundTripper
	model string
}

func (g guarded) RoundTrip(req *http.Request) (*http.Response, error) {
	if a := g.list.Admit(g.model); a != Admitted {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, fmt.Errorf("%w: Tinfoil's router list does not admit %s: %s", apierr.ErrUnattested, g.model, a)
	}
	resp, err := g.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	g.list.heard(g.model, resp)
	return resp, nil
}

func (g guarded) HeaderWait() time.Duration {
	p, ok := upstream.PatienceOf(g.next)
	if !ok {
		return 0
	}
	return p.HeaderWait()
}

func (g guarded) WithoutHeaderWait() http.RoundTripper {
	if p, ok := upstream.PatienceOf(g.next); ok {
		g.next = p.WithoutHeaderWait()
	}
	return g
}

func (l *List) heard(model string, resp *http.Response) {
	enclave := resp.Header.Get(EnclaveHeader)
	if enclave == "" && resp.StatusCode >= http.StatusBadRequest {
		return
	}
	now := l.now()
	c := check{replied: replied{model: model, enclave: enclave}}
	r := l.latest.Load()
	if r != nil && r.manifest.Models[model].Lists(enclave, now) {
		return
	}
	if r != nil {
		c.afterRead = r.n
	}
	select {
	case l.checks <- c:
	default:
	}
}
