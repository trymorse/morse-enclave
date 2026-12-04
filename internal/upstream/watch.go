package upstream

import (
	"context"
	"io"
	"net/http"
	"sync"
)

type Watch struct {
	mu   sync.Mutex
	open int
	sent int
	idle []func()
}

type watchKey struct{}

func WithWatch(ctx context.Context, w *Watch) context.Context {
	return context.WithValue(ctx, watchKey{}, w)
}

// why: only a post, as with attempt, so an attestation or key fetch on the way to a chat leaves the count alone.
func watchOf(req *http.Request) *Watch {
	if req.Method != http.MethodPost {
		return nil
	}
	w, _ := req.Context().Value(watchKey{}).(*Watch)
	return w
}

func (w *Watch) Open() (open, sent int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.open, w.sent
}

func (w *Watch) OnIdle(f func()) {
	w.mu.Lock()
	if w.open > 0 {
		w.idle = append(w.idle, f)
		w.mu.Unlock()
		return
	}
	w.mu.Unlock()
	f()
}

func (w *Watch) begin() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.open++
}

func (w *Watch) wrote() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.sent++
}

func (w *Watch) end(sent bool) {
	w.mu.Lock()
	w.open--
	if sent {
		w.sent--
	}
	var idle []func()
	if w.open == 0 {
		idle, w.idle = w.idle, nil
	}
	w.mu.Unlock()
	for _, f := range idle {
		f()
	}
}

type watchedBody struct {
	io.ReadCloser
	once sync.Once
	end  func()
}

func (b *watchedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.once.Do(b.end)
	}
	return n, err
}

func (b *watchedBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.end)
	return err
}
