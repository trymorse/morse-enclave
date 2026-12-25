package worker

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/charactercheck"
	"morse/backend/internal/promptcheck"
)

const (
	promptCheckTimeout  = 5 * time.Second
	promptCheckAttempts = 2
	// why: a character's text runs to charactercheck.MaxText, and both attempts fit the 30 seconds a caller waits.
	characterCheckTimeout = 14 * time.Second
)

type PromptCheck struct {
	Scorer     promptcheck.Scorer
	Pictures   promptcheck.PictureScorer
	Characters charactercheck.Scorer
	Timeout    time.Duration
	Pause      time.Duration
	totals     promptcheck.Totals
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
	return scored(ctx, cmp.Or(c.Timeout, promptCheckTimeout), func(ctx context.Context) (bool, error) {
		scores, err := c.Scorer.Score(ctx, ask)
		if err != nil {
			return false, err
		}
		return promptcheck.Refuses(ask, scores)
	})
}

func scored[T any](ctx context.Context, limit time.Duration, ask func(context.Context) (T, error)) (T, error) {
	var answer T
	var err error
	for range promptCheckAttempts {
		if answer, err = scoredOnce(ctx, limit, ask); err == nil || ctx.Err() != nil || errors.Is(err, promptcheck.ErrBusy) {
			return answer, err
		}
	}
	return answer, err
}

func scoredOnce[T any](ctx context.Context, limit time.Duration, ask func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return ask(ctx)
}

func (w *InProcess) CheckCharacter(ctx context.Context, text string) (charactercheck.Scores, error) {
	if text == "" || len(text) > charactercheck.MaxText {
		return charactercheck.Scores{}, apierr.ErrInvalidBody
	}
	check := w.promptCheck
	if check == nil || check.Characters == nil {
		return charactercheck.Scores{}, apierr.ErrPromptCheckDown
	}
	scores, err := scored(ctx, cmp.Or(check.Timeout, characterCheckTimeout), func(ctx context.Context) (charactercheck.Scores, error) {
		return check.Characters.ScoreCharacter(ctx, text)
	})
	if err != nil {
		return charactercheck.Scores{}, fmt.Errorf("%w: %w", apierr.ErrPromptCheckDown, err)
	}
	return scores, nil
}

func (w *InProcess) promptChecks() []promptcheck.Total {
	if w.promptCheck == nil {
		return nil
	}
	return w.promptCheck.totals.Ended(w.now())
}
