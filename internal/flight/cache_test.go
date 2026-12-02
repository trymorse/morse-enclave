package flight

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// why: internal/nras's jwks cache failed this about once in 300 runs, as "after 2 jwks fetches, want the cached
// keys": a reader that missed the value and joined a fetch that ended first started a second fetch.
func TestAReaderThatMissedTheValueWhileAFetchFinishedDoesNotFetchAgain(t *testing.T) {
	t0 := time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)
	const maxAge = time.Hour
	for run := 0; run < 3000; run++ {
		var fetches atomic.Int32
		entered, release := make(chan struct{}), make(chan struct{})
		c := &Cache[int]{MaxAge: maxAge, MinRefetch: time.Minute, Timeout: time.Minute,
			Fetch: func(context.Context) (int, error) {
				if fetches.Add(1) == 1 {
					close(entered)
					<-release
				}
				return 7, nil
			}}
		first := make(chan struct{})
		go func() { defer close(first); c.Current(context.Background(), t0) }()
		<-entered
		var late sync.WaitGroup
		for range 4 {
			late.Add(1)
			go func() {
				defer late.Done()
				if v, err := c.Current(context.Background(), t0.Add(maxAge-time.Second)); v != 7 || err != nil {
					t.Errorf("run %d: got %d, %v, want the fetched 7", run, v, err)
				}
			}()
		}
		close(release)
		<-first
		late.Wait()
		if n := fetches.Load(); n != 1 {
			t.Fatalf("run %d: %d fetches, want the one the readers joined", run, n)
		}
	}
}

// why: MORS-573 step 3: a send the gateway refused re-reads the session list, and the list it gets back is one
// fetched after the refusal, never the cached one it was refused on, however close the last fetch was.
func TestNewerWaitsOutTheRetryGapAndReturnsAValueFetchedSinceItArrived(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var fetches atomic.Int32
		c := &Cache[string]{
			Fetch: func(context.Context) (string, error) {
				return fmt.Sprintf("list-%d", fetches.Add(1)), nil
			},
			MaxAge: 5 * time.Second, MinRefetch: time.Second, Timeout: 30 * time.Second,
		}
		now := time.Now()
		if v, _ := c.Current(context.Background(), now); v != "list-1" {
			t.Fatalf("first read got %q", v)
		}
		start := time.Now()
		v, err := c.Newer(context.Background(), now)
		if err != nil || v != "list-2" {
			t.Errorf("got %q and %v, want the list fetched after the call began", v, err)
		}
		if waited := time.Since(start); waited != time.Second {
			t.Errorf("waited %v, want the one second left of the retry gap", waited)
		}
	})
}

// why: MORS-573 step 3: an ordinary fetch under way when a refused caller arrives may have read the source before
// the change the caller learned of, and a slower fetch must never replace a newer snapshot.
func TestNewerSkipsAFetchAlreadyUnderWayAndTheNewestSnapshotStays(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var fetches atomic.Int32
		release := make(chan struct{})
		c := &Cache[string]{
			Fetch: func(ctx context.Context) (string, error) {
				n := fetches.Add(1)
				if n == 2 {
					<-release
				}
				return fmt.Sprintf("list-%d", n), nil
			},
			MaxAge: 5 * time.Second, MinRefetch: time.Second, Timeout: 30 * time.Second,
		}
		now := time.Now()
		c.Current(context.Background(), now)
		later := now.Add(2 * time.Second)
		go c.Refresh(context.Background(), later)
		synctest.Wait()
		got := make(chan string, 1)
		go func() {
			v, _ := c.Newer(context.Background(), later)
			got <- v
		}()
		synctest.Wait()
		select {
		case v := <-got:
			t.Fatalf("returned %q while the earlier fetch was still under way", v)
		default:
		}
		close(release)
		synctest.Wait()
		if v := <-got; v != "list-3" {
			t.Errorf("got %q, want the third list, fetched after the call arrived", v)
		}
		if v, _ := c.Current(context.Background(), later.Add(2*time.Second)); v != "list-3" {
			t.Errorf("the cache holds %q, want the newest snapshot kept", v)
		}
	})
}

// why: MORS-573 step 3: callers that all learned the list was stale share one fetch per retry gap, so a crowd of
// them never reads the source faster than an ordinary caller does.
func TestManyRefusedCallersShareTheFetchesTheRetryGapAllows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var fetches atomic.Int32
		c := &Cache[string]{
			Fetch:  func(context.Context) (string, error) { return fmt.Sprintf("list-%d", fetches.Add(1)), nil },
			MaxAge: 5 * time.Second, MinRefetch: time.Second, Timeout: 30 * time.Second,
		}
		now := time.Now()
		c.Current(context.Background(), now)
		start := time.Now()
		var wg sync.WaitGroup
		for range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c.Newer(context.Background(), now)
			}()
		}
		wg.Wait()
		if n := fetches.Load(); n != 2 {
			t.Errorf("%d fetches for 20 callers, want the first one and one shared by the crowd", n)
		}
		if elapsed := time.Since(start); elapsed != time.Second {
			t.Errorf("took %v, want one retry gap", elapsed)
		}
	})
}

// why: MORS-573 step 3: fetches of a model stay a second apart for every caller, measured from when each began, even
// for a refused caller that arrived part way through a slow fetch and waited for it.
func TestNewerKeepsTheGapBetweenFetchStartsAfterJoiningASlowFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var starts []time.Time
		c := &Cache[string]{
			Fetch: func(ctx context.Context) (string, error) {
				starts = append(starts, time.Now())
				if len(starts) == 1 {
					time.Sleep(800 * time.Millisecond)
				}
				return fmt.Sprintf("list-%d", len(starts)), nil
			},
			MaxAge: 5 * time.Second, MinRefetch: time.Second, Timeout: 30 * time.Second,
		}
		go c.Refresh(context.Background(), time.Now())
		synctest.Wait()
		time.Sleep(100 * time.Millisecond)
		v, err := c.Newer(context.Background(), time.Now())
		if err != nil || v != "list-2" || len(starts) != 2 {
			t.Fatalf("got %q, %v after %d fetches, want the second list", v, err, len(starts))
		}
		if gap := starts[1].Sub(starts[0]); gap != time.Second {
			t.Errorf("the second fetch began %v after the first, want exactly the second the gap allows", gap)
		}
		if _, fetched, _ := c.Refresh(context.Background(), starts[1].Add(900*time.Millisecond)); fetched {
			t.Error("a fetch 900ms after the second began went ahead, so the second was stamped earlier than it began")
		}
	})
}

// why: MORS-573 step 3: the one fresh read a refused send waits for ends at the existing request budget, joined flights
// and waits included, instead of starting the budget over for each flight it joins.
func TestNewerEndsAtTheRequestBudgetHoweverManyFlightsItJoins(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &Cache[string]{
			Fetch: func(ctx context.Context) (string, error) {
				select {
				case <-time.After(1500 * time.Millisecond):
				case <-ctx.Done():
				}
				return "list", nil
			},
			MaxAge: 5 * time.Second, MinRefetch: time.Second, Timeout: 2 * time.Second,
		}
		go c.Refresh(context.Background(), time.Now())
		synctest.Wait()
		start := time.Now()
		_, err := c.Newer(context.Background(), start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("got %v, want the budget to end the call", err)
		}
		if took := time.Since(start); took != 2*time.Second {
			t.Errorf("took %v, want the 2s budget for the whole call", took)
		}
		time.Sleep(5 * time.Second)
	})
}

// why: MORS-573 step 3: the proxy's ordinary list reads and a refused device's fresh reads share one cache, so fetches
// of a model start at least a second apart however the two paths interleave around a slow fetch.
func TestOrdinaryAndFreshReadsKeepASecondBetweenFetchStarts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var starts []time.Time
		c := &Cache[string]{
			Fetch: func(ctx context.Context) (string, error) {
				starts = append(starts, time.Now())
				if len(starts) == 1 {
					time.Sleep(800 * time.Millisecond)
				}
				return fmt.Sprintf("list-%d", len(starts)), nil
			},
			MaxAge: 5 * time.Second, MinRefetch: time.Second, Timeout: 30 * time.Second,
		}
		ctx := context.Background()
		go c.Refresh(ctx, time.Now())
		synctest.Wait()
		time.Sleep(100 * time.Millisecond)
		c.Newer(ctx, time.Now())
		time.Sleep(500 * time.Millisecond)
		c.Refresh(ctx, time.Now())
		time.Sleep(time.Second)
		c.Refresh(ctx, time.Now())
		time.Sleep(100 * time.Millisecond)
		c.Newer(ctx, time.Now())
		if len(starts) != 4 {
			t.Fatalf("%d fetches began, want 4: the ordinary read half a second after the second fetch must be skipped", len(starts))
		}
		for i := 1; i < len(starts); i++ {
			if gap := starts[i].Sub(starts[i-1]); gap < time.Second {
				t.Errorf("fetch %d began %v after fetch %d, want at least a second", i+1, gap, i)
			}
		}
	})
}
