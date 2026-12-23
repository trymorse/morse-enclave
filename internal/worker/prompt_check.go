package worker

import (
	"cmp"
	"context"
	"errors"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/promptcheck"
)

const (
	promptCheckTimeout  = 5 * time.Second
	promptCheckAttempts = 2
)

type PromptCheck struct {
	Scorer   promptcheck.Scorer
	Pictures promptcheck.PictureScorer
	Timeout  time.Duration
	Pause    time.Duration
	totals   promptcheck.Totals
}

type Screened struct{ Uncensored, Adult bool }

func (s Screened) rule() promptcheck.Rule {
	if s.Adult {
		return promptcheck.AnyOfPerson
	}
	return promptcheck.SexualOfPerson
}

func (w *InProcess) screen(ctx context.Context, kind promptcheck.Kind, ask promptcheck.Ask) error {
	check := w.promptCheck
	if check == nil || check.Scorer == nil {
		return apierr.ErrPromptCheckDown
	}
	refused, err := check.refuses(ctx, ask)
	return w.verdict(ctx, kind, refused, err, apierr.ErrPromptRefused)
}

func (w *InProcess) verdict(ctx context.Context, kind promptcheck.Kind, refused bool, err error, refusal apierr.Error) error {
	totals := &w.promptCheck.totals
	switch {
	case err != nil && ctx.Err() != nil && !errors.Is(context.Cause(ctx), errClipCheckSlow):
		return ctx.Err()
	case err != nil:
		totals.Add(w.now(), kind, promptcheck.Unavailable)
		return apierr.ErrPromptCheckDown
	case refused:
		totals.Add(w.now(), kind, promptcheck.Refused)
		return refusal
	}
	totals.Add(w.now(), kind, promptcheck.Allowed)
	return nil
}

func (c *PromptCheck) refuses(ctx context.Context, ask promptcheck.Ask) (bool, error) {
	var err error
	for range promptCheckAttempts {
		var refused bool
		if refused, err = c.once(ctx, ask); err == nil || ctx.Err() != nil || errors.Is(err, promptcheck.ErrBusy) {
			return refused, err
		}
	}
	return false, err
}

func (c *PromptCheck) once(ctx context.Context, ask promptcheck.Ask) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, cmp.Or(c.Timeout, promptCheckTimeout))
	defer cancel()
	scores, err := c.Scorer.Score(ctx, ask)
	if err != nil {
		return false, err
	}
	return promptcheck.Refuses(ask, scores)
}

func (w *InProcess) promptChecks() []promptcheck.Total {
	if w.promptCheck == nil {
		return nil
	}
	return w.promptCheck.totals.Ended(w.now())
}
