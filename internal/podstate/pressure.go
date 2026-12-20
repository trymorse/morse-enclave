package podstate

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"
	"sync"
)

type Pressure struct {
	Running     int     `json:"running"`
	Waiting     int     `json:"waiting"`
	Limit       int     `json:"limit"`
	Speed       float64 `json:"tokens_per_second"`
	WaitMS      int64   `json:"predicted_wait_ms"`
	Overflow    float64 `json:"overflow_share"`
	DirectChats int64   `json:"direct_chats"`
	PodsStarted int64   `json:"pods_started"`
	PodsRefused int64   `json:"pods_refused"`
}

func (p Pressure) Valid() bool {
	return p.Running >= 0 && p.Waiting >= 0 && p.Limit > 0 && p.WaitMS >= -1 &&
		p.Speed >= 0 && !math.IsInf(p.Speed, 0) && p.Overflow >= 0 && p.Overflow <= 1 &&
		p.DirectChats >= -1 && p.PodsStarted >= -1 && p.PodsRefused >= -1
}

func (p Pressure) OverflowBasisPoints() uint16 {
	return uint16(math.Round(p.Overflow * 10_000))
}

func (p *Pressure) UnmarshalJSON(body []byte) error {
	var wire struct {
		Running     *int     `json:"running"`
		Waiting     *int     `json:"waiting"`
		Limit       *int     `json:"limit"`
		Speed       *float64 `json:"tokens_per_second"`
		WaitMS      *int64   `json:"predicted_wait_ms"`
		Overflow    *float64 `json:"overflow_share"`
		DirectChats *int64   `json:"direct_chats"`
		PodsStarted *int64   `json:"pods_started"`
		PodsRefused *int64   `json:"pods_refused"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		return err
	}
	if wire.Running == nil || wire.Waiting == nil || wire.Limit == nil || wire.Speed == nil || wire.WaitMS == nil || wire.Overflow == nil {
		return errors.New("modelhost pressure is incomplete")
	}
	direct := int64(-1)
	if wire.DirectChats != nil {
		direct = *wire.DirectChats
	}
	podsStarted, podsRefused := int64(-1), int64(-1)
	if wire.PodsStarted != nil {
		podsStarted = *wire.PodsStarted
	}
	if wire.PodsRefused != nil {
		podsRefused = *wire.PodsRefused
	}
	read := Pressure{*wire.Running, *wire.Waiting, *wire.Limit, *wire.Speed, *wire.WaitMS, *wire.Overflow, direct, podsStarted, podsRefused}
	if !read.Valid() {
		return errors.New("modelhost pressure is out of range")
	}
	*p = read
	return nil
}

func FromHeaders(h http.Header) (Pressure, bool) {
	run, e1 := strconv.Atoi(h.Get("X-Modelhost-Running"))
	waiting, e2 := strconv.Atoi(h.Get("X-Modelhost-Waiting"))
	limit, e3 := strconv.Atoi(h.Get("X-Modelhost-Limit"))
	speed, e4 := strconv.ParseFloat(h.Get("X-Modelhost-Tokens-Per-Second"), 64)
	wait, e5 := strconv.ParseInt(h.Get("X-Modelhost-Predicted-Wait-Ms"), 10, 64)
	share, e6 := strconv.ParseFloat(h.Get("X-Modelhost-Overflow-Share"), 64)
	p := Pressure{run, waiting, limit, speed, wait, share, -1, -1, -1}
	return p, e1 == nil && e2 == nil && e3 == nil && e4 == nil && e5 == nil && e6 == nil && p.Valid()
}

type readingKey struct{}

type reading struct {
	mu sync.Mutex
	p  *Pressure
}

func Track(ctx context.Context) (context.Context, func() *Pressure) {
	r := new(reading)
	return context.WithValue(ctx, readingKey{}, r), func() *Pressure {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.p
	}
}

func SeeHeaders(ctx context.Context, status int, h http.Header) {
	r, ok := ctx.Value(readingKey{}).(*reading)
	if !ok || status/100 != 2 && status != http.StatusTooManyRequests {
		return
	}
	p, valid := FromHeaders(h)
	if valid {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.p = &p
	}
}

type HandBack struct{ Cause error }

func (e HandBack) Error() string { return e.Cause.Error() }
func (e HandBack) Unwrap() error { return e.Cause }

func HandedBack(err error) bool {
	_, ok := errors.AsType[HandBack](err)
	return ok
}
