package worker

import (
	"errors"

	"morse/backend/internal/chat"
	"morse/backend/internal/compaction"
)

// why: an API key's chat is its developer's to frame, and a sealed one is closed by the app that seals it. It goes in
// once the prompt is counted, so a chat that fits its window by the app's count still does.
func (o *openedChat) underBaseRule() error {
	if !o.baseRule {
		return nil
	}
	req, err := o.call.UnderBaseRule()
	if err != nil {
		return err
	}
	o.call.Request = req
	return nil
}

func (o *openedChat) compact(cast chat.Cast) error {
	if err := o.underLaunch(cast); err != nil {
		return err
	}
	o.asked = askedOutput(o.call.Request)
	promptBytes, err := o.call.PromptTextBytes()
	if err != nil {
		return err
	}
	if err := o.underBaseRule(); err != nil {
		return err
	}
	compact, err := o.call.AsCompaction(compaction.PromptWithin(o.asked))
	switch {
	case errors.Is(err, chat.ErrOpenToolCall):
		return errOpenToolCall
	case err != nil:
		return err
	}
	o.character, o.promptBytes = o.played(cast), promptBytes
	o.call.Request = compact
	return nil
}
