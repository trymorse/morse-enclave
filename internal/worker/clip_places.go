package worker

import (
	"context"
	"maps"
	"sync"
	"time"

	"morse/backend/internal/media"
)

type checkedClipID struct{ route, id string }

type clipTurn uint8

const (
	clipTurnPlace clipTurn = iota
	clipTurnPassed
)

type clipPlaces struct {
	mu      sync.Mutex
	taken   int
	holders map[string]bool
	passed  map[checkedClipID]time.Time
	changed chan struct{}
}

func newClipPlaces() *clipPlaces {
	return &clipPlaces{holders: map[string]bool{}, passed: map[checkedClipID]time.Time{}, changed: make(chan struct{})}
}

func (p *clipPlaces) turn(ctx context.Context, holder string, clip checkedClipID, now func() time.Time) (clipTurn, error) {
	for {
		turn, changed := p.try(holder, clip, now())
		if changed == nil {
			return turn, nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
}

func (p *clipPlaces) try(holder string, clip checkedClipID, now time.Time) (clipTurn, <-chan struct{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if at, ok := p.passed[clip]; ok && now.Sub(at) < media.VideoKeep {
		return clipTurnPassed, nil
	}
	if p.taken == clipsHeld || p.holders[holder] {
		return 0, p.changed
	}
	p.taken++
	if holder != "" {
		p.holders[holder] = true
	}
	return clipTurnPlace, nil
}

func (p *clipPlaces) pass(clip checkedClipID, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	maps.DeleteFunc(p.passed, func(_ checkedClipID, at time.Time) bool { return now.Sub(at) >= media.VideoKeep })
	p.passed[clip] = now
	p.wake()
}

func (p *clipPlaces) release(holder string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.taken--
	delete(p.holders, holder)
	p.wake()
}

func (p *clipPlaces) wake() {
	close(p.changed)
	p.changed = make(chan struct{})
}
