package worker

import (
	"context"
	"slices"
	"sync"

	"morse/backend/internal/catalog"
	"morse/backend/internal/upstream"
)

type ProviderRequest struct {
	Provider catalog.EndpointID
	ID       string
}

func (p ProviderRequest) Valid() bool { return upstream.ValidRequestID(p.ID) }

// why: the trailer has a fixed room, most of which a signed receipt takes; a run rarely sends more than three requests.
const (
	requestsInTrailer = 8
	requestsPath      = "/requests"
)

// why: a privacy or safety check's own requests are never logged, since one would tell the relay that a sealed call was
// checked.
type requestLog struct {
	mu      sync.Mutex
	noted   []ProviderRequest
	taken   int
	running int
	later   chan []ProviderRequest
}

func (l *requestLog) under(ctx context.Context, provider catalog.EndpointID) context.Context {
	return upstream.WithRequestIDs(ctx, func(id string) { l.note(ProviderRequest{Provider: provider, ID: id}) })
}

func (l *requestLog) note(r ProviderRequest) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if r.Valid() && !slices.Contains(l.noted, r) {
		l.noted = append(l.noted, r)
	}
}

func (l *requestLog) try() (ended func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.running++
	return sync.OnceFunc(func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.running--
		l.close()
	})
}

func (l *requestLog) take(m *Measured) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.taken = min(len(l.noted), requestsInTrailer)
	m.Requests = slices.Clone(l.noted[:l.taken])
	if l.running == 0 && l.taken == len(l.noted) {
		return
	}
	l.later = make(chan []ProviderRequest, 1)
	m.LaterRequests, m.MoreRequests = l.later, true
	l.close()
}

func (l *requestLog) close() {
	if l.running > 0 || l.later == nil {
		return
	}
	l.later <- slices.Clone(l.noted[l.taken:])
	close(l.later)
	l.later = nil
}
