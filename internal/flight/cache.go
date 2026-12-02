package flight

import (
	"context"
	"sync/atomic"
	"time"
)

// Cache holds the last value Fetch produced. Fetch attempts are at least MinRefetch apart, and one that fails
// keeps the previous value and reports its error until the next attempt.
type Cache[T any] struct {
	Fetch        func(context.Context) (T, error)
	MaxAge       time.Duration
	MinRefetch   time.Duration
	Timeout      time.Duration
	RefreshAhead time.Duration

	ahead atomic.Bool
	begun atomic.Uint64

	latest atomic.Pointer[cached[T]]
	group  Group[refresh[T]]
}

type cached[T any] struct {
	began     uint64
	value     T
	fetchedAt time.Time
	triedAt   time.Time
	startedAt time.Time
	err       error
}

type refresh[T any] struct {
	*cached[T]
	fetched bool
}

// Current is the value while it is younger than MaxAge, whatever a later attempt did, and otherwise a Refresh.
func (c *Cache[T]) Current(ctx context.Context, now time.Time) (T, error) {
	if e := c.young(now); e != nil {
		if c.RefreshAhead > 0 && now.Sub(e.fetchedAt) >= c.MaxAge-c.RefreshAhead && now.Sub(e.triedAt) >= c.MinRefetch {
			c.refreshAhead(now)
		}
		return e.value, nil
	}
	value, _, err := c.refresh(ctx, now, true)
	return value, err
}

// Read is Current with the last attempt's failure reported beside a value that is still young.
func (c *Cache[T]) Read(ctx context.Context, now time.Time) (value T, fetched bool, err error) {
	if e := c.young(now); e != nil {
		return e.value, false, e.err
	}
	return c.refresh(ctx, now, true)
}

func (c *Cache[T]) Newer(ctx context.Context, now time.Time) (T, error) {
	arrival := c.begun.Load()
	began := time.Now()
	at := func() time.Time { return now.Add(elapsed(began)) }
	if c.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}
	for {
		r, err := c.group.Do(ctx, "", c.Timeout, func(flight context.Context) (refresh[T], error) {
			prev := c.latest.Load()
			if prev == nil || prev.began > arrival {
				if prev != nil {
					return refresh[T]{cached: prev}, nil
				}
				start := at()
				return c.fetch(flight, start, start), nil
			}
			if gap := prev.startedAt.Add(c.MinRefetch).Sub(at()); gap > 0 {
				select {
				case <-time.After(gap):
				case <-flight.Done():
					return refresh[T]{cached: prev}, flight.Err()
				}
			}
			start := at()
			return c.fetch(flight, start, start), nil
		})
		if err != nil {
			if e := c.latest.Load(); e != nil {
				return e.value, err
			}
			var zero T
			return zero, err
		}
		if r.began > arrival {
			return r.value, r.err
		}
		// why: the flight joined was a Refresh that kept the value refused; ask again for one fetched since.
	}
}

func (c *Cache[T]) FetchedAt() time.Time {
	if e := c.latest.Load(); e != nil {
		return e.fetchedAt
	}
	return time.Time{}
}

func (c *Cache[T]) young(now time.Time) *cached[T] {
	if e := c.latest.Load(); e != nil && !e.fetchedAt.IsZero() && now.Sub(e.fetchedAt) < c.MaxAge {
		return e
	}
	return nil
}

func (c *Cache[T]) Refresh(ctx context.Context, now time.Time) (value T, fetched bool, err error) {
	return c.refresh(ctx, now, false)
}

// why: a reader that found no young value (ifStale) asks again inside the flight: the fetch it would have
// joined can finish between its check and its turn, and its value is young by then.
func (c *Cache[T]) refresh(ctx context.Context, now time.Time, ifStale bool) (value T, fetched bool, err error) {
	// why: the flight starts on its own goroutine, so the gap is judged from the moment it starts, as now plus the time
	// since this call began: the same reading Newer takes. The fetch is stamped with now itself, the caller's clock.
	began := time.Now()
	r, err := c.group.Do(ctx, "", c.Timeout, func(ctx context.Context) (refresh[T], error) {
		if ifStale {
			if e := c.young(now); e != nil {
				return refresh[T]{cached: e}, nil
			}
		}
		at := now.Add(elapsed(began))
		prev := c.latest.Load()
		if prev != nil && at.Sub(prev.startedAt) < c.MinRefetch {
			return refresh[T]{cached: prev}, nil
		}
		return c.fetch(ctx, now, at), nil
	})
	if err != nil {
		if e := c.latest.Load(); e != nil {
			return e.value, false, err
		}
		return value, false, err
	}
	return r.value, r.fetched, r.err
}

func elapsed(began time.Time) time.Duration {
	return time.Since(began).Truncate(time.Millisecond)
}

func (c *Cache[T]) fetch(ctx context.Context, now, started time.Time) refresh[T] {
	prev := c.latest.Load()
	began := c.begun.Add(1)
	value, err := c.Fetch(ctx)
	next := &cached[T]{triedAt: now, startedAt: started, err: err, began: began}
	switch {
	case err == nil:
		next.value, next.fetchedAt = value, now
	case prev != nil:
		next.value, next.fetchedAt = prev.value, prev.fetchedAt
	}
	c.latest.Store(next)
	return refresh[T]{cached: next, fetched: true}
}

func (c *Cache[T]) refreshAhead(now time.Time) {
	if !c.ahead.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer c.ahead.Store(false)
		// why: the request that noticed the age may end before the fetch does, so the fetch keeps no context of it.
		c.Refresh(context.Background(), now)
	}()
}
