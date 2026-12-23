package measure

import (
	"math"

	"morse/backend/internal/chat"
)

type RawCount struct {
	Prompt, Messages, Visible int
	Plain                     bool
	PromptBy                  PromptTokenizer
}

type PromptTokenizer uint8

const (
	ModelsTokenizer PromptTokenizer = iota
	OtherTokenizers
)

const TemplateTokensPerMessage = 32

func (l Learned) Counted(route string, e Evidence, raw RawCount) Counted {
	return l.Figures(route, ThinkingTerms{}).Counted(e, raw)
}

func (f RouteFigures) Counted(e Evidence, raw RawCount) Counted {
	c := Counted{Prompt: f.countedPrompt(e, raw)}
	if raw.Visible > 0 {
		c.Completion = Reading{Tokens: raw.Visible, Method: MethodCounted}
		if f.CompletionOffset.Learned && !e.HidesReasoning {
			most := max(raw.Visible, e.OutputLimit, e.ReasoningCap)
			c.Completion = Reading{Tokens: min(max(raw.Visible+f.CompletionOffset.Offset, 0), most), Method: MethodCalibrated}
		}
	}
	return c
}

func (f RouteFigures) countedPrompt(e Evidence, raw RawCount) Reading {
	if raw.Prompt <= 0 || e.SealedWhole {
		return Reading{}
	}
	tokens := raw.Prompt + TemplateTokensPerMessage*(raw.Messages+2) + e.Attachments*AttachmentTokens
	fits := tokens < e.promptEstimate().Tokens
	switch raw.PromptBy {
	case ModelsTokenizer:
		if f.PromptOverhead.Learned && raw.Plain {
			return Reading{Tokens: max(raw.Prompt+f.PromptOverhead.Offset, 0), Method: MethodCalibrated}
		}
		if fits {
			return Reading{Tokens: tokens, Method: MethodCounted}
		}
	case OtherTokenizers:
		if fits {
			return Reading{Tokens: tokens, Method: MethodRequestBytes}
		}
	}
	return Reading{}
}

func (e Evidence) Samples(route string, raw RawCount) []Sample {
	reported := e.Upstream.Normalized()
	var out []Sample
	if raw.Prompt > 0 && reported.PromptTokens > 0 {
		out = append(out, Sample{Route: route, Figure: FigurePromptOverhead, Value: float64(reported.PromptTokens - raw.Prompt)})
	}
	if raw.Visible > 0 && reported.CompletionTokens > 0 && !e.HidesReasoning {
		out = append(out, Sample{Route: route, Figure: FigureCompletionOffset, Value: float64(reported.CompletionTokens - raw.Visible)})
	}
	if e.HidesReasoning && reported.ReasoningTokens > 0 && e.Thinking.Duration > 0 && !e.ReasonedAgain {
		out = append(out, Sample{Route: route, Figure: FigureThinkingRate, Value: float64(reported.ReasoningTokens) / e.Thinking.Duration.Seconds()})
	}
	if visible, ok := e.streamedVisibleTokens(reported); ok {
		if r, streamed := e.Reply.(Streamed); streamed && r.VisibleBytes > 0 {
			out = append(out, Sample{Route: route, Figure: FigureReplyBytesPerToken, Value: sizeHidingBytesPerToken(float64(r.VisibleBytes) / float64(visible))})
		}
	}
	return out
}

func (e Evidence) streamedVisibleTokens(reported chat.Usage) (int, bool) {
	hiddenReasoningUnreported := e.HidesReasoning && e.ReasoningRequested && reported.ReasoningTokens == 0
	if e.Outcome != Completed || hiddenReasoningUnreported {
		return 0, false
	}
	visible := reported.CompletionTokens
	if e.HidesReasoning {
		visible -= reported.ReasoningTokens
	}
	return visible, visible > 0
}

func sizeHidingBytesPerToken(v float64) float64 {
	return min(max(math.Round(v*2)/2, minReplyBytesPerToken), maxReplyBytesPerToken)
}
