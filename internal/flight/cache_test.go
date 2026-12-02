package flight

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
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
