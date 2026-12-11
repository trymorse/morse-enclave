package flight

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestCacheAndKeyedSeeded(t *testing.T) {
	rng := rand.New(rand.NewPCG(0xf116, 0x9e3779b97f4a7c15))
	checkSeededCacheReadAndFailure(t, rng)
	checkSeededCacheCancelledWaiter(t)
	checkSeededCacheYoungRecheck(t)
	checkSeededKeyedEviction(t, rng)
}

func checkSeededCacheReadAndFailure(t *testing.T, rng *rand.Rand) {
	t.Helper()
	var n atomic.Int32
	failNext := atomic.Bool{}
	errBoom := errors.New("boom")
	c := &Cache[int]{
		MaxAge:     10 * time.Second,
		MinRefetch: 2 * time.Second,
		Timeout:    time.Second,
		Fetch: func(context.Context) (int, error) {
			if failNext.Load() {
				return 0, errBoom
			}
			return int(n.Add(1)), nil
		},
	}
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	v, fetched, err := c.Read(context.Background(), now)
	if err != nil || !fetched || v != 1 {
		t.Fatalf("first Read = (%d, %v, %v), want (1, true, nil)", v, fetched, err)
	}
	v, fetched, err = c.Read(context.Background(), now.Add(time.Second))
	if err != nil || fetched || v != 1 {
		t.Fatalf("young Read = (%d, %v, %v), want (1, false, nil)", v, fetched, err)
	}
	failNext.Store(true)
	v, fetched, err = c.Refresh(context.Background(), now.Add(3*time.Second))
	if !errors.Is(err, errBoom) || !fetched || v != 1 {
		t.Fatalf("failed Refresh = (%d, %v, %v), want (1, true, boom)", v, fetched, err)
	}
	v, fetched, err = c.Read(context.Background(), now.Add(4*time.Second))
	if !errors.Is(err, errBoom) || fetched || v != 1 {
		t.Fatalf("young Read after fail = (%d, %v, %v), want (1, false, boom)", v, fetched, err)
	}
	failNext.Store(false)
	for range 16 {
		now = now.Add(time.Duration(rng.IntN(15)+11) * time.Second)
		v, _, err = c.Read(context.Background(), now)
		if err != nil || v < 2 {
			t.Fatalf("seeded Read = (%d, %v)", v, err)
		}
	}
}

func checkSeededCacheCancelledWaiter(t *testing.T) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var calls atomic.Int32
		c := &Cache[int]{
			MaxAge:     10 * time.Second,
			MinRefetch: time.Second,
			Timeout:    time.Minute,
			Fetch: func(ctx context.Context) (int, error) {
				if calls.Add(1) == 1 {
					return 10, nil
				}
				<-release
				return 20, nil
			},
		}
		now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
		if _, err := c.Current(context.Background(), now); err != nil {
			t.Fatalf("seed Current: %v", err)
		}
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		if v, err := c.Newer(cancelled, now.Add(2*time.Second)); !errors.Is(err, context.Canceled) || v != 10 {
			t.Fatalf("cancelled Newer = (%d, %v), want (10, canceled)", v, err)
		}
		if v, fetched, err := c.Read(cancelled, now.Add(20*time.Second)); !errors.Is(err, context.Canceled) || fetched || v != 10 {
			t.Fatalf("cancelled stale Read = (%d, %v, %v), want (10, false, canceled)", v, fetched, err)
		}
		done := make(chan int, 1)
		go func() {
			v, _ := c.Current(context.Background(), now.Add(20*time.Second))
			done <- v
		}()
		synctest.Wait()
		close(release)
		if got := <-done; got != 20 {
			t.Fatalf("stale Current = %d, want 20", got)
		}
	})
}

func checkSeededCacheYoungRecheck(t *testing.T) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
		release := make(chan struct{})
		c := &Cache[int]{
			MaxAge:     10 * time.Second,
			MinRefetch: 0,
			Timeout:    time.Minute,
			Fetch: func(ctx context.Context) (int, error) {
				<-release
				return 30, nil
			},
		}
		go func() { _, _ = c.Current(context.Background(), now) }()
		synctest.Wait()
		c.latest.Store(&cached[int]{value: 25, fetchedAt: now, startedAt: now})
		close(release)
		synctest.Wait()
		if v, _, err := c.refresh(context.Background(), now.Add(time.Second), true); err != nil || v != 30 {
			t.Fatalf("refresh after young = (%d, %v)", v, err)
		}
	})
}

func checkSeededKeyedEviction(t *testing.T, rng *rand.Rand) {
	t.Helper()
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	k := &Keyed[int]{
		Max:     3,
		Timeout: time.Second,
		Fetch: func(_ context.Context, key string, at time.Time) (int, time.Time, error) {
			ttl := time.Duration(rng.IntN(60)+10) * time.Second
			return len(key), at.Add(ttl), nil
		},
	}
	for i := range 24 {
		key := fmt.Sprintf("k-%d", i)
		if _, err := k.Get(context.Background(), key, now); err != nil {
			t.Fatalf("Keyed.Get(%q): %v", key, err)
		}
		if len(k.entries) > k.Max {
			t.Fatalf("Keyed entries = %d > Max %d", len(k.entries), k.Max)
		}
	}
}
