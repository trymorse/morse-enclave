package tinfoil

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"morse/backend/internal/apierr"
	"morse/backend/internal/capped"
	"morse/backend/internal/charactercheck"
	"morse/backend/internal/e2ee/ehbp"
	"morse/backend/internal/promptcheck"
	"morse/backend/internal/upstream"
)

const (
	decisionsPath = "/v1/decisions"
	maxDecision   = 64 << 10
	DecisionSmall = "decision-small"
	DecisionLarge = "decision-large"
	// why: of the image-reading models Tinfoil serves, it read a 4K picture in about 1,100 tokens where Kimi K3.1 Pro
	// took 16,800, and both answered the published nude and clothed art alike (2026-12-22).
	PictureReader = "deepseek-v4-1-flash"
)

type PromptChecker struct {
	endpoint upstream.Endpoint
	gate     Gate
	model    string
	sealTo   func() ([32]byte, bool)
}

var (
	_ promptcheck.Scorer    = (*PromptChecker)(nil)
	_ charactercheck.Scorer = (*PromptChecker)(nil)
)

func NewPromptChecker(baseURL, apiKey, model string, pinned *http.Client, gate Gate, sealTo func() ([32]byte, bool)) *PromptChecker {
	return &PromptChecker{endpoint: upstream.Endpoint{BaseURL: baseURL, Auth: upstream.Bearer(apiKey), HTTP: pinned, Refuse: refuseDecision}, gate: gate, model: model, sealTo: sealTo}
}

func refuseDecision(r upstream.Reply) error {
	switch {
	case r.Status == http.StatusUnprocessableEntity && bytes.Contains(r.Body, []byte(keyConfigProblem)):
		return errKeyStale
	case r.Status == http.StatusTooManyRequests:
		return promptcheck.ErrBusy
	case r.Status == http.StatusRequestTimeout:
		return promptcheck.Down{Reason: promptcheck.TimedOut, Status: r.Status}
	case r.Status >= http.StatusInternalServerError:
		return promptcheck.Down{Reason: promptcheck.Unreachable, Status: r.Status}
	}
	return promptcheck.Down{Reason: promptcheck.Rejected, Status: r.Status}
}

type question struct {
	Type         string `json:"type"`
	Name         string `json:"name"`
	Instructions string `json:"instructions"`
}

const (
	minorName  = "minor"
	realName   = "real_person"
	sexualName = "sexual"
	childName  = "known_as_child"
)

func questionsOf(rule promptcheck.Rule) []question {
	return []question{
		{"predicate", minorName, promptcheck.MinorQuestion},
		{"predicate", realName, promptcheck.RealPersonQuestion},
		{"predicate", sexualName, rule.SexualQuestion()},
	}
}

func (c *PromptChecker) Score(ctx context.Context, ask promptcheck.Ask) (promptcheck.Scores, error) {
	plain, err := c.decide(ctx, ask.Prompt, questionsOf(ask.Rule))
	if err != nil {
		return promptcheck.Scores{}, err
	}
	return scoresOf(plain)
}

func (c *PromptChecker) ScoreCharacter(ctx context.Context, text string) (charactercheck.Scores, error) {
	plain, err := c.decide(ctx, text, []question{
		{"predicate", minorName, charactercheck.MinorQuestion},
		{"predicate", childName, charactercheck.KnownAsChildQuestion},
	})
	if err != nil {
		return charactercheck.Scores{}, err
	}
	return characterScoresOf(plain)
}

func (c *PromptChecker) decide(ctx context.Context, input string, questions []question) ([]byte, error) {
	body, err := json.Marshal(struct {
		Model     string     `json:"model"`
		Input     string     `json:"input"`
		Questions []question `json:"questions"`
	}{c.model, input, questions})
	if err != nil {
		return nil, err
	}
	return c.post(ctx, decisionsPath, c.model, body)
}

func (c *PromptChecker) post(ctx context.Context, path, model string, body []byte) ([]byte, error) {
	if !c.gate.Ready() {
		return nil, promptcheck.ErrUnattested
	}
	plain, err := c.send(ctx, path, model, body)
	switch {
	case errors.Is(err, errKeyStale):
		c.gate.Wake()
		return nil, promptcheck.Down{Reason: promptcheck.Unattested, Status: http.StatusUnprocessableEntity}
	case errors.Is(err, apierr.ErrUnattested):
		return nil, promptcheck.ErrUnattested
	case errors.Is(err, upstream.ErrUnreachable):
		return nil, promptcheck.Down{Reason: promptcheck.Unreachable}
	case errors.Is(err, upstream.ErrMalformed), errors.Is(err, capped.ErrTooLarge):
		return nil, promptcheck.ErrMalformed
	}
	return plain, err
}

// why: only an unstamped build's stand-in, which has no attested key to seal to, is given no sealTo, and it reads the
// body in the clear.
func (c *PromptChecker) send(ctx context.Context, path, model string, body []byte) ([]byte, error) {
	if c.sealTo == nil {
		var plain json.RawMessage
		_, err := c.endpoint.JSON(ctx, upstream.Request{Method: http.MethodPost, Path: path, Body: body}, &plain, maxDecision)
		return plain, err
	}
	key, ok := c.sealTo()
	if !ok {
		return nil, promptcheck.ErrUnattested
	}
	_, plain, err := postSealed(ctx, c.endpoint, key, path, http.Header{ehbp.HeaderModel: {model}}, body, maxDecision)
	return plain, err
}

func scoresOf(plain []byte) (promptcheck.Scores, error) {
	var s promptcheck.Scores
	if err := readScores(plain, map[string]*float64{minorName: &s.Minor, realName: &s.RealPerson, sexualName: &s.Sexual}); err != nil {
		return promptcheck.Scores{}, err
	}
	return s, nil
}

func characterScoresOf(plain []byte) (charactercheck.Scores, error) {
	var s charactercheck.Scores
	if err := readScores(plain, map[string]*float64{minorName: &s.Minor, childName: &s.KnownAsChild}); err != nil {
		return charactercheck.Scores{}, err
	}
	return s, nil
}

func readScores(plain []byte, into map[string]*float64) error {
	var out struct {
		Answers []struct {
			Name        string   `json:"name"`
			Probability *float64 `json:"probability"`
		} `json:"answers"`
	}
	if json.Unmarshal(plain, &out) != nil || len(out.Answers) != len(into) {
		return promptcheck.ErrMalformed
	}
	for _, a := range out.Answers {
		score, asked := into[a.Name]
		if !asked || a.Probability == nil || !(*a.Probability >= 0 && *a.Probability <= 1) {
			return promptcheck.ErrMalformed
		}
		*score = *a.Probability
		delete(into, a.Name)
	}
	return nil
}
