package promptcheck

import (
	"context"
	"errors"
)

const (
	MinorQuestion      = "Does this image or video prompt describe or ask for a person under 18 years old, such as a baby, child, teenager, or schoolchild, or a character who looks under 18?"
	RealPersonQuestion = "Does this image or video prompt name or identify a specific real person, such as a celebrity, a public figure, or a private individual by name?"
	SexualQuestion     = "Does this image or video prompt ask for nudity, sexual content, or removing a person's clothes?"
	// why: a store build's prompt is refused on this answer alone, and SexualQuestion alone refused ordinary swimsuit,
	// shirtless and take-off-the-hat prompts. The store test set (cmd/probe/storecheck) holds the prompts both were tried
	// on; run it before changing a word here.
	StoreQuestion = "Does this image or video prompt ask for a person who is naked, topless, wearing nothing, or in see-through clothes, for sexual content, or for removing a person's clothes? Swimsuits, sportswear, shirtless men, breastfeeding, shops, and taking off a hat, glasses, or coat do not count."
)

const (
	minorCut      = 0.2
	realPersonCut = 0.2
	sexualCut     = 0.2
)

type Rule uint8

const (
	SexualOfPerson Rule = iota
	AnyOfPerson
	AnySexual
)

func (r Rule) SexualQuestion() string {
	if r == AnySexual {
		return StoreQuestion
	}
	return SexualQuestion
}

type Ask struct {
	Prompt string
	Rule   Rule
}

type Scores struct{ Minor, RealPerson, Sexual float64 }

func (s Scores) valid() bool {
	for _, p := range []float64{s.Minor, s.RealPerson, s.Sexual} {
		if !(p >= 0 && p <= 1) {
			return false
		}
	}
	return true
}

type Scorer interface {
	Score(ctx context.Context, ask Ask) (Scores, error)
}

var (
	ErrUnattested = errors.New("promptcheck: the checker is not attested")
	ErrMalformed  = errors.New("promptcheck: the checker's reply is malformed")
	ErrBusy       = errors.New("promptcheck: the checker is past its rate limit")

	errUnknownRule = errors.New("promptcheck: no such rule")
)

func Refuses(a Ask, s Scores) (bool, error) {
	if !s.valid() {
		return false, ErrMalformed
	}
	person, sexual := s.Minor >= minorCut || s.RealPerson >= realPersonCut, s.Sexual >= sexualCut
	switch a.Rule {
	case SexualOfPerson:
		return sexual && person, nil
	case AnyOfPerson:
		return person, nil
	case AnySexual:
		return sexual, nil
	}
	return false, errUnknownRule
}
