package worker

import (
	"context"
	"errors"
	"expvar"
	"slices"
	"sync"
	"time"

	"morse/backend/internal/billing/measure"
	"morse/backend/internal/chat"
)

const (
	countBudget      = 2 * time.Second
	maxTranscript    = 4 << 20
	transcriptPerTok = 16
	concurrentCounts = 2
)

var countsSkipped = expvar.NewMap("counts_skipped")

func transcriptLimit(c chat.Call) int {
	return min(maxTranscript, max(c.OutputLimit, 1)*transcriptPerTok)
}

type pendingCount struct {
	route      string
	tokens     TokenSource
	evidence   measure.Evidence
	call       chat.Call
	transcript *chat.Transcript
}

type counters struct {
	slots   chan struct{}
	ctx     context.Context
	cancel  context.CancelFunc
	running sync.WaitGroup
}

func (c *counters) init(slots int) {
	if slots == 0 {
		slots = concurrentCounts
	}
	c.slots = make(chan struct{}, slots)
	c.ctx, c.cancel = context.WithCancel(context.Background())
}

func (w *InProcess) Drain() {
	w.mu.Lock()
	w.counters.cancel()
	w.mu.Unlock()
	w.counters.running.Wait()
}

// The drain cancels under the lock and a new count checks for it under the lock, because a WaitGroup forbids an
// Add once Wait may be running on a zero count.
func (w *InProcess) counts(h Handle, work func(ctx context.Context) Count) <-chan Count {
	out := make(chan Count, 1)
	ctx, stop := context.WithCancel(context.Background())
	w.mu.Lock()
	if w.counters.ctx.Err() != nil {
		delete(w.opened, h)
		w.mu.Unlock()
		stop()
		countsSkipped.Add("draining", 1)
		close(out)
		return out
	}
	w.counters.running.Add(1)
	if e := w.opened[h]; e != nil {
		e.stopCount = stop
	}
	w.mu.Unlock()
	go func() {
		defer w.counters.running.Done()
		defer close(out)
		defer stop()
		out <- work(ctx)
	}()
	return out
}

func (w *InProcess) startCount(h Handle, p *pendingCount, f measure.RouteFigures) <-chan Count {
	return w.counts(h, func(ctx context.Context) Count {
		raw, ok := w.count(ctx, p, billedPrompt)
		if !ok {
			return Count{}
		}
		e := p.evidence
		e.Counted = f.Counted(e, raw)
		return Count{Measurement: e.Measure(), Counted: true}
	})
}

func (w *InProcess) startProof(h Handle, e measure.Evidence, u unproven) <-chan Count {
	return w.counts(h, func(ctx context.Context) Count {
		ctx, cancel := context.WithTimeout(ctx, w.proofBudget)
		defer cancel()
		defer context.AfterFunc(w.counters.ctx, cancel)()
		receipt, err := u.prove(ctx)
		if err != nil {
			return Count{}
		}
		e.Upstream = u.usage
		return Count{Measurement: e.Measure(), Counted: true, Receipt: receipt}
	})
}

func (w *InProcess) startSample(h Handle, p *pendingCount) <-chan Count {
	return w.counts(h, func(ctx context.Context) Count {
		var raw measure.RawCount
		if p.tokens != nil {
			var ok bool
			if raw, ok = w.count(ctx, p, sampledPrompt); !ok {
				return Count{}
			}
		}
		return Count{Samples: p.evidence.Samples(p.route, raw)}
	})
}

type promptOf func(chat.Call) (texts []string, messages int, plain, ok bool)

func billedPrompt(c chat.Call) ([]string, int, bool, bool) {
	texts, messages, ok := c.RenderedPromptTexts()
	plainTexts, plain := c.PromptTexts()
	return texts, messages, plain && slices.Equal(texts, plainTexts), ok
}

func sampledPrompt(c chat.Call) ([]string, int, bool, bool) {
	texts, ok := c.PromptTexts()
	return texts, 0, ok, ok
}

func (w *InProcess) count(ctx context.Context, p *pendingCount, prompt promptOf) (measure.RawCount, bool) {
	select {
	case w.counters.slots <- struct{}{}:
	default:
		countsSkipped.Add("busy", 1)
		return measure.RawCount{}, false
	}
	defer func() { <-w.counters.slots }()
	ctx, cancel := context.WithTimeout(ctx, countBudget)
	defer cancel()
	defer context.AfterFunc(w.counters.ctx, cancel)()
	raw, err := p.raw(ctx, prompt)
	switch {
	case err == nil:
		return raw, true
	case w.counters.ctx.Err() != nil:
		countsSkipped.Add("draining", 1)
	case errors.Is(err, context.DeadlineExceeded):
		countsSkipped.Add("timeout", 1)
	}
	return measure.RawCount{}, false
}

func (p *pendingCount) raw(ctx context.Context, prompt promptOf) (measure.RawCount, error) {
	switch tokens := p.tokens.(type) {
	case ModelTokenizer:
		raw, err := p.rawPrompt(ctx, tokens, prompt)
		if err != nil {
			return measure.RawCount{}, err
		}
		raw.Visible, err = sumOf(ctx, tokens, p.transcript.Texts())
		return raw, err
	case EstimatingTokenizer:
		raw, err := p.rawPrompt(ctx, tokens, prompt)
		raw.PromptBy = measure.OtherTokenizers
		return raw, err
	}
	return measure.RawCount{}, nil
}

func (p *pendingCount) rawPrompt(ctx context.Context, tokens TokenCounter, prompt promptOf) (measure.RawCount, error) {
	texts, messages, plain, ok := prompt(p.call)
	if !ok {
		return measure.RawCount{}, nil
	}
	n, err := sumOf(ctx, tokens, texts)
	return measure.RawCount{Prompt: n, Messages: messages, Plain: plain}, err
}

func sumOf(ctx context.Context, tokens TokenCounter, texts []string) (int, error) {
	n := 0
	for _, text := range texts {
		counted, err := tokens.Count(ctx, text)
		if err != nil {
			return 0, err
		}
		n += counted
	}
	return n, nil
}
