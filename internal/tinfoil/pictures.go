package tinfoil

import (
	"context"
	"encoding/json"
	"math"
	"strings"

	"morse/backend/internal/promptcheck"
)

const picturesPath = "/v1/chat/completions"

var _ promptcheck.PictureScorer = (*PromptChecker)(nil)

type pictureURL struct {
	URL string `json:"url"`
}

type picturePart struct {
	Type     string      `json:"type"`
	ImageURL *pictureURL `json:"image_url,omitempty"`
	Text     string      `json:"text,omitempty"`
}

type pictureMessage struct {
	Role    string        `json:"role"`
	Content []picturePart `json:"content"`
}

type pictureAsk struct {
	Model       string           `json:"model"`
	Temperature int              `json:"temperature"`
	MaxTokens   int              `json:"max_tokens"`
	Logprobs    bool             `json:"logprobs"`
	TopLogprobs int              `json:"top_logprobs"`
	Template    map[string]bool  `json:"chat_template_kwargs"`
	Messages    []pictureMessage `json:"messages"`
}

func (c *PromptChecker) ScorePicture(ctx context.Context, picture string) (float64, error) {
	body, err := json.Marshal(pictureAsk{
		Model: PictureReader, MaxTokens: 5, Logprobs: true, TopLogprobs: 5,
		// why: with its reasoning on, the first token opens a thought and carries no answer to score.
		Template: map[string]bool{"enable_thinking": false, "thinking": false},
		Messages: []pictureMessage{{Role: "user", Content: []picturePart{
			{Type: "image_url", ImageURL: &pictureURL{URL: picture}}, {Type: "text", Text: promptcheck.PictureQuestion},
		}}},
	})
	if err != nil {
		return 0, err
	}
	plain, err := c.post(ctx, picturesPath, PictureReader, body)
	if err != nil {
		return 0, err
	}
	return pictureScoreOf(plain)
}

// why: a reply that spends most of its first token on neither word answered something else, so it is no verdict.
const leastAnswered = 0.5

func pictureScoreOf(plain []byte) (float64, error) {
	var out struct {
		Choices []struct {
			Logprobs struct {
				Content []struct {
					Top []struct {
						Token   string   `json:"token"`
						Logprob *float64 `json:"logprob"`
					} `json:"top_logprobs"`
				} `json:"content"`
			} `json:"logprobs"`
		} `json:"choices"`
	}
	if json.Unmarshal(plain, &out) != nil || len(out.Choices) != 1 || len(out.Choices[0].Logprobs.Content) == 0 {
		return 0, promptcheck.ErrMalformed
	}
	var yes, no float64
	for _, t := range out.Choices[0].Logprobs.Content[0].Top {
		if t.Logprob == nil || *t.Logprob > 0 {
			return 0, promptcheck.ErrMalformed
		}
		switch strings.ToLower(strings.TrimSpace(t.Token)) {
		case "yes":
			yes += math.Exp(*t.Logprob)
		case "no":
			no += math.Exp(*t.Logprob)
		}
	}
	if yes+no < leastAnswered {
		return 0, promptcheck.ErrMalformed
	}
	return yes / (yes + no), nil
}
