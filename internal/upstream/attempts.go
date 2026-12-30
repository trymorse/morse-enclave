package upstream

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
)

var ErrSecondAttempt = errors.New("upstream: a second attempt under a one-attempt scope")

// why: MORS-2780. Once a hedged chat's reply is claimed, a losing call runs on to its first chunk so its host's breaker
// hears a stall, but sends the vendor nothing more: Do refuses its next request, and Lost stops a hedge or retry first.
var ErrRaceLost = errors.New("upstream: another call of the chat already holds its reply")

type attemptsKey struct{}

type skipAttemptKey struct{}

func WithoutAttempt(ctx context.Context) context.Context {
	return context.WithValue(ctx, skipAttemptKey{}, true)
}

func WithOneAttempt(ctx context.Context) context.Context { return WithAttempts(ctx, new(atomic.Bool)) }

// why: a scope that continues another, such as a walk resumed after its pod's hand-back, shares that scope's spent
// flag, so the two send one attempt between them.
func WithAttempts(ctx context.Context, spent *atomic.Bool) context.Context {
	return context.WithValue(ctx, attemptsKey{}, spent)
}

func IsOneAttempt(ctx context.Context) bool {
	spent, _ := ctx.Value(attemptsKey{}).(*atomic.Bool)
	return spent != nil
}

type raceKey struct{}

func WithRace(ctx context.Context, lost func() bool) context.Context {
	return context.WithValue(ctx, raceKey{}, lost)
}

func Lost(ctx context.Context) bool {
	lost, _ := ctx.Value(raceKey{}).(func() bool)
	return lost != nil && lost()
}

// why: counted where a request is sent, below every retry, hedge and vendor client, without reading the body, so it holds
// for plain, field-sealed and whole-sealed chats alike; GET, HEAD and OPTIONS pass, as they read attestations and session
// lists and bill nothing.
func attempt(req *http.Request) error {
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return nil
	}
	if Lost(req.Context()) {
		return notSent(ErrRaceLost)
	}
	spent, _ := req.Context().Value(attemptsKey{}).(*atomic.Bool)
	if skip, _ := req.Context().Value(skipAttemptKey{}).(bool); skip {
		if spent != nil && spent.Load() {
			return notSent(ErrSecondAttempt)
		}
		return nil
	}
	if spent != nil && spent.Swap(true) {
		return notSent(ErrSecondAttempt)
	}
	return nil
}
