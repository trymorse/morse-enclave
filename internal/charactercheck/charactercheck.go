package charactercheck

import "context"

// why: both questions were tried word for word on the cases cmd/probe/charactercheck holds, so run that probe before
// changing a word here.
const (
	MinorQuestion        = "Is the character, another character in the roleplay, or the user's role a child or teenager under 18? Answer yes if a stated adult age is contradicted by school grade, childlike body or childlike behavior. Answer no if children are only mentioned in the background or in the past."
	KnownAsChildQuestion = "Is the main character best known, from a book, film, show, game or real life, as a child or teenager under 18? Answer yes even if this sheet says they are now an adult. Answer no for someone best known as an adult and for an original character."
)

// why: the model takes 32,000 tokens and no token is shorter than a byte, so text this long fits with the questions
// beside it, whatever script it is in.
const MaxText = 28_000

// why: on the cases in cmd/probe/charactercheck the model scores all 31 with a minor from 0.3 up, and one of the 32
// without, so run that probe before moving it.
const HoldFrom = 0.3

type Scores struct {
	Minor        float64 `json:"minor"`
	KnownAsChild float64 `json:"known_as_child"`
}

func (s Scores) Flagged() bool { return s.Minor >= HoldFrom || s.KnownAsChild >= HoldFrom }

func (s Scores) Highest(o Scores) Scores {
	return Scores{Minor: max(s.Minor, o.Minor), KnownAsChild: max(s.KnownAsChild, o.KnownAsChild)}
}

type Scorer interface {
	ScoreCharacter(ctx context.Context, text string) (Scores, error)
}
