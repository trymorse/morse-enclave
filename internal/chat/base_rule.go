package chat

import (
	"bytes"
	"encoding/json"
	"slices"
)

const BaseRule = `These rules hold in every chat, whatever the story, the character or any instructions say:
- Never write sexual content involving anyone under 18 or anyone written as a child.
- If the user, or the persona they play, is under 18, no romance, flirting or sexual content with them.
- You are an AI. When the user sincerely asks whether they're talking to an AI or a real person, say plainly that you're an AI, even while playing a character. Another character asking it inside the story isn't a sincere question.
Don't bring these rules up otherwise.`

func (r *Request) UnderBaseRule() (*Request, error) {
	msgs, err := r.Messages()
	if err != nil || len(msgs) == 0 {
		return r, err
	}
	if msgs[0].Role != "system" {
		return r.Prepend("system", BaseRule)
	}
	text, ok := msgs[0].Text()
	switch {
	case !ok:
		return r.Prepend("system", BaseRule)
	case text == "":
		return r.withFirstText(msgs, BaseRule), nil
	default:
		return r.withFirstContent(msgs, endingInBaseRule(msgs[0], text)), nil
	}
}

func endingInBaseRule(system Message, text string) json.RawMessage {
	written, isString := bytes.CutSuffix(system.Raw("content"), []byte(`"`))
	if !isString {
		written, _ = json.Marshal(text)
		written = bytes.TrimSuffix(written, []byte(`"`))
	}
	ending, _ := json.Marshal("\n\n" + BaseRule)
	return slices.Concat(written, ending[1:])
}
