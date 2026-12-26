package worker

import (
	"sync"
	"time"

	"morse/backend/internal/billing/measure"
	"morse/backend/internal/chat"
)

const (
	// why: the shortest time a vendor here documents keeping a cached prompt is Anthropic's 5 minutes from its last use
	// (https://docs.claude.com/en/docs/build-with-claude/prompt-caching).
	earlierCallLife  = 5 * time.Minute
	earlierCallsKept = 1 << 16
)

type earlierCalls struct {
	mu    sync.Mutex
	held  map[chat.Prefix]heldPrompt
	order []heldName
}

type heldPrompt struct {
	held       int
	heldPrompt int
	heldAt     time.Time
	prompt     int
	promptAt   time.Time
}

func (h heldPrompt) latest() time.Time {
	if h.promptAt.After(h.heldAt) {
		return h.promptAt
	}
	return h.heldAt
}

type heldName struct {
	name chat.Prefix
	at   time.Time
}

type earlierCredit struct {
	cached         int
	promptFloor    int
	uncachedSuffix int
}

func (c *earlierCalls) keep(name chat.Prefix, held, prompt int, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.held == nil {
		c.held = map[chat.Prefix]heldPrompt{}
	}
	h := c.held[name]
	if held > 0 {
		h.held, h.heldPrompt, h.heldAt = held, prompt, now
	}
	if prompt > 0 {
		h.prompt, h.promptAt = prompt, now
	}
	c.held[name] = h
	c.order = append(c.order, heldName{name, now})
	for len(c.order) > earlierCallsKept || now.Sub(c.order[0].at) > earlierCallLife {
		oldest := c.order[0]
		c.order = c.order[1:]
		if c.held[oldest.name].latest().Equal(oldest.at) {
			delete(c.held, oldest.name)
		}
	}
}

func freshBefore(at, opened time.Time) bool {
	return !at.IsZero() && !at.After(opened) && opened.Sub(at) <= earlierCallLife
}

func (c *earlierCalls) before(names []chat.Prefix, opened time.Time, suffix func(from int) int) earlierCredit {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out earlierCredit
	foundCached := false
	for i := len(names) - 1; i >= 0; i-- {
		h, ok := c.held[names[i]]
		if !ok {
			continue
		}
		if !foundCached && h.held > 0 && freshBefore(h.heldAt, opened) {
			foundCached = true
			out.cached = h.held
			out.uncachedSuffix = suffix(i + 1)
			if h.heldPrompt > 0 {
				out.promptFloor = max(out.promptFloor, h.heldPrompt+out.uncachedSuffix)
			}
		}
		if h.prompt > 0 && freshBefore(h.promptAt, opened) {
			out.promptFloor = max(out.promptFloor, h.prompt+suffix(i+1))
		}
	}
	return out
}

func (w *InProcess) earlierCall(a attempt, account string, e measure.Evidence, opened time.Time) earlierCredit {
	if account == "" || a.route.speaks != nil || e.Unsent || e.Outcome == measure.Rejected {
		return earlierCredit{}
	}
	reported := e.Upstream.Normalized()
	held := reported.CachedPromptTokens + reported.CacheWritePromptTokens
	names, ok := a.call.Prefixes([]byte(w.instance + "\x00" + string(a.route.endpoint) + "\x00" + string(a.route.model) + "\x00" + a.call.Effort() + "\x00" + account))
	if !ok || len(names) == 0 {
		return earlierCredit{}
	}
	if reported.PromptTokens > 0 {
		w.earlier.keep(names[len(names)-1], held, reported.PromptTokens, time.Now())
		return earlierCredit{}
	}
	return w.earlier.before(names, opened, func(from int) int {
		return a.call.SuffixTokens(from, measure.AttachmentTokens)
	})
}
