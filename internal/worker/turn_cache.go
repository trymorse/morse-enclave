package worker

import (
	"slices"
	"sync"
	"time"

	"morse/backend/internal/billing/measure"
	"morse/backend/internal/chat"
)

const (
	// why: the shortest time a vendor here documents keeping a cached prompt is Anthropic's 5 minutes from its last use
	// (https://docs.claude.com/en/docs/build-with-claude/prompt-caching).
	turnCacheLife = 5 * time.Minute
	turnCacheSize = 1 << 16
)

type turnCache struct {
	mu    sync.Mutex
	held  map[chat.Prefix]heldPrompt
	order []heldName
}

type heldPrompt struct {
	tokens int
	at     time.Time
}

type heldName struct {
	name chat.Prefix
	at   time.Time
}

func (c *turnCache) keep(name chat.Prefix, tokens int, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.held == nil {
		c.held = map[chat.Prefix]heldPrompt{}
	}
	c.held[name] = heldPrompt{tokens, now}
	c.order = append(c.order, heldName{name, now})
	for len(c.order) > turnCacheSize || now.Sub(c.order[0].at) > turnCacheLife {
		oldest := c.order[0]
		c.order = c.order[1:]
		if c.held[oldest.name].at.Equal(oldest.at) {
			delete(c.held, oldest.name)
		}
	}
}

func (c *turnCache) before(names []chat.Prefix, opened time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, name := range slices.Backward(names) {
		if h, ok := c.held[name]; ok && !h.at.After(opened) && opened.Sub(h.at) <= turnCacheLife {
			return h.tokens
		}
	}
	return 0
}

func (w *InProcess) cachedByEarlierCall(a attempt, turn string, e measure.Evidence, opened time.Time) int {
	if turn == "" || a.route.speaks != nil || e.Unsent || e.Outcome == measure.Rejected {
		return 0
	}
	reported := e.Upstream.Normalized()
	held := reported.CachedPromptTokens + reported.CacheWritePromptTokens
	if reported.PromptTokens > 0 && held == 0 {
		return 0
	}
	names, ok := a.call.Prefixes([]byte(w.instance + "\x00" + string(a.route.endpoint) + "\x00" + string(a.route.model) + "\x00" + a.call.Effort() + "\x00" + turn))
	if !ok || len(names) == 0 {
		return 0
	}
	if reported.PromptTokens > 0 {
		w.turns.keep(names[len(names)-1], held, time.Now())
		return 0
	}
	return w.turns.before(names, opened)
}
