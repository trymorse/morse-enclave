package worker

import (
	"context"
	"net"
	"net/http"
	"sync"
	"time"

	"morse/backend/internal/upstream"
	"morse/backend/internal/vsock"
)

const vsockCooldown = 5 * time.Second

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type fallbackDialer struct {
	primary  dialFunc
	fallback dialFunc
	cooldown time.Duration
	now      func() time.Time

	mu        sync.Mutex
	retryAt   time.Time
	lastVsock bool
}

func newFallbackDialer(primary, fallback dialFunc, cooldown time.Duration, now func() time.Time) *fallbackDialer {
	if now == nil {
		now = time.Now
	}
	return &fallbackDialer{primary: primary, fallback: fallback, cooldown: cooldown, now: now}
}

func (d *fallbackDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	skip := !d.retryAt.IsZero() && d.now().Before(d.retryAt)
	d.mu.Unlock()
	if !skip {
		conn, err := d.primary(ctx, "vsock", addr)
		if err == nil {
			d.mu.Lock()
			d.retryAt = time.Time{}
			d.lastVsock = true
			d.mu.Unlock()
			return conn, nil
		}
		d.mu.Lock()
		d.retryAt = d.now().Add(d.cooldown)
		d.lastVsock = false
		d.mu.Unlock()
	}
	return d.fallback(ctx, network, addr)
}

// why: direct AF_VSOCK streams bypass veil-proxy's single port-1024 TUN stream while keeping TCP 10.0.0.2:8080
// as an automatic fallback for dev and rolling deploys against older enclave images.
func HTTPClientWithVsock(cid, port uint32) *http.Client {
	tcp := &net.Dialer{Timeout: 5 * time.Second, KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 2 * time.Second, Interval: time.Second, Count: 3}}
	primary := func(ctx context.Context, _, _ string) (net.Conn, error) {
		dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		return vsock.DialContext(dialCtx, cid, port)
	}
	dialer := newFallbackDialer(primary, tcp.DialContext, vsockCooldown, time.Now)
	return &http.Client{Transport: &http.Transport{
		DialContext:         dialer.DialContext,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     90 * time.Second,
		ReadBufferSize:      upstream.TrailerRoom,
	}}
}
