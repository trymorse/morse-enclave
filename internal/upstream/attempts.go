package upstream

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
)

var ErrSecondAttempt = errors.New("upstream: a second attempt under a one-attempt scope")

type attemptsKey struct{}

func WithOneAttempt(ctx context.Context) context.Context {
	return context.WithValue(ctx, attemptsKey{}, new(atomic.Bool))
}

// why: counted where a request is sent, below every retry, hedge and vendor client, without reading the body, so it holds
// for plain, field-sealed and whole-sealed chats alike; GET, HEAD and OPTIONS pass, as they read attestations and session
// lists and bill nothing.
func attempt(req *http.Request) error {
	spent, _ := req.Context().Value(attemptsKey{}).(*atomic.Bool)
	if spent == nil {
		return nil
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return nil
	}
	if spent.Swap(true) {
		return notSent(ErrSecondAttempt)
	}
	return nil
}
