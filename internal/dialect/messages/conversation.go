package messages

import (
	"fmt"
	"slices"
	"strings"

	"morse/backend/internal/apierr"
	"morse/backend/internal/dataurl"
	"morse/backend/internal/dialect"
)

// why: a client replays an assistant turn's thinking blocks whole, as Anthropic requires. A thinking block's text
// reaches the model as the turn's reasoning_content (thinkingOf), and a redacted one holds nothing to send.
var dropped = []string{"thinking", "redacted_thinking"}

func thinkingOf(c content) string {
	blocks, _ := c.(blockContent)
	var thought strings.Builder
	for _, b := range blocks {
		if b.Type == "thinking" {
			thought.WriteString(b.Thinking)
		}
	}
	return thought.String()
}

// why: an error names its block by its place among the kept blocks, as the decoder before this one did.
func blocksOf(c content, at string) ([]block, error) {
	switch c := c.(type) {
	case nil:
		return nil, nil
	case textContent:
		return []block{{Type: "text", Text: &c.text}}, nil
	case blockContent:
		kept := make([]block, 0, len(c))
		for _, b := range c {
			if !slices.Contains(dropped, b.Type) {
				kept = append(kept, b)
			}
		}
		return kept, nil
	case unfitContent:
		return nil, invalid(at + ": Input should be a string or a list of content blocks")
	}
	panic("messages: unreachable content")
}

func refusedBlock(at, typ string) apierr.Error {
	switch typ {
	case "document":
		return invalid(at + ": Morse does not take document blocks. Send the document's text as a text block.")
	case "":
		return invalid(at + ".type: Field required")
	}
	return invalid(fmt.Sprintf("%s: Morse does not take %s blocks. It takes text, image (base64), tool_use, and tool_result blocks.", at, typ))
}

func textOf(c content, at string) (dialect.Text, error) {
	blocks, err := blocksOf(c, at)
	if err != nil {
		return dialect.Text{}, err
	}
	texts := make([]dialect.Text, 0, len(blocks))
	for i, b := range blocks {
		if b.Type != "text" || b.Text == nil {
			return dialect.Text{}, refusedBlock(fmt.Sprintf("%s.%d", at, i), b.Type)
		}
		texts = append(texts, *b.Text)
	}
	return dialect.JoinText(texts, "\n\n"), nil
}

func textMessage(role string, text dialect.Text) dialect.ChatMessage {
	return dialect.ChatMessage{Role: role, Content: text}
}

// conversation is the Chat Completions messages of a Messages request: its system prompt first, then each turn. A
// user turn's tool results become tool messages ahead of the rest of the turn, so they follow the assistant's calls.
func conversation(system content, raw turns) ([]dialect.ChatMessage, error) {
	var out []dialect.ChatMessage
	if system != nil {
		text, err := textOf(system, "system")
		if err != nil {
			return nil, err
		}
		out = append(out, textMessage("system", text))
	}
	var list turnList
	switch raw := raw.(type) {
	case nil:
		return nil, invalid("messages: Field required")
	case unfitTurns:
		return nil, invalid("messages: Input should be a valid list of messages")
	case turnList:
		list = raw
	}
	for i, m := range list {
		turn, err := turnOf(m, i)
		if err != nil {
			return nil, err
		}
		out = append(out, turn...)
	}
	return out, nil
}

func turnOf(m message, i int) ([]dialect.ChatMessage, error) {
	at := fmt.Sprintf("messages.%d.content", i)
	switch m.Role {
	case "user":
		return userTurn(m.Content, at)
	case "assistant":
		return assistantTurn(m.Content, at)
	case "system":
		text, err := textOf(m.Content, at)
		return []dialect.ChatMessage{textMessage("system", text)}, err
	}
	return nil, invalid(fmt.Sprintf("messages.%d.role: Input should be 'user' or 'assistant'", i))
}

func userTurn(c content, at string) ([]dialect.ChatMessage, error) {
	blocks, err := blocksOf(c, at)
	if err != nil {
		return nil, err
	}
	var results []dialect.ChatMessage
	var shown []dialect.ChatPart
	var parts []dialect.ChatPart
	for i, b := range blocks {
		switch {
		case b.Type == "text" && b.Text != nil:
			parts = append(parts, dialect.TextPart{Text: *b.Text})
		case b.Type == "image":
			part, err := imagePart(b.Source, fmt.Sprintf("%s.%d", at, i))
			if err != nil {
				return nil, err
			}
			parts = append(parts, part)
		case b.Type == "tool_result":
			result, images, err := toolResult(b, fmt.Sprintf("%s.%d", at, i))
			if err != nil {
				return nil, err
			}
			results = append(results, result)
			if len(images) > 0 {
				shown = append(append(shown, dialect.TextPart{Text: dialect.TextOf(fmt.Sprintf(imagesOfCall, b.ToolUseID))}), images...)
			}
		default:
			return nil, refusedBlock(fmt.Sprintf("%s.%d", at, i), b.Type)
		}
	}
	if parts = append(shown, parts...); len(parts) > 0 {
		results = append(results, dialect.ChatMessage{Role: "user", Content: dialect.PartsContent(parts)})
	}
	return results, nil
}

func imagePart(s source, at string) (dialect.ChatPart, error) {
	var image imageSource
	switch s := s.(type) {
	case nil:
		return nil, invalid(at + ".source: Field required")
	case unfitSource:
		return nil, invalid(at + ".source: Input should be an object")
	case imageSource:
		image = s
	}
	switch image.Type {
	case "base64":
		mediaType := strings.ToLower(strings.TrimSpace(image.MediaType))
		if !dataurl.IsSupportedImageMediaType(mediaType) {
			what := "an empty media_type"
			if mediaType != "" {
				what = mediaType
			}
			param := at + ".source.media_type"
			return nil, apierr.Invalid(400, "unsupported_input",
				fmt.Sprintf("%s: %s is not a supported image type. Send image/png, image/jpeg, image/webp, or image/gif.", param, what)).Naming(param)
		}
		return dialect.ImagePart{URL: "data:" + image.MediaType + ";base64," + image.Data}, nil
	case "url":
		return nil, invalid(at + ".source: Morse does not take an image linked by URL. Attach the image as a base64 source.")
	}
	return nil, invalid(fmt.Sprintf("%s.source: Morse does not take %s image sources. Attach the image as a base64 source.", at, image.Type))
}

// why: a Chat Completions tool message holds text alone, so an image a tool returned, as Claude Code's Read does for a
// picture, goes in the user message after the turn's tool messages, and the tool message says so.
const (
	imagesOfCall = "The image output of tool call %s:"
	imagesFollow = "[This tool returned image output. It is attached in the next message.]"
)

func toolResult(b block, at string) (dialect.ChatMessage, []dialect.ChatPart, error) {
	if b.ToolUseID == "" {
		return dialect.ChatMessage{}, nil, invalid(at + ".tool_use_id: Field required")
	}
	blocks, err := blocksOf(b.Content, at+".content")
	if err != nil {
		return dialect.ChatMessage{}, nil, err
	}
	texts := make([]dialect.Text, 0, len(blocks)+1)
	var images []dialect.ChatPart
	for i, c := range blocks {
		switch {
		case c.Type == "text" && c.Text != nil:
			texts = append(texts, *c.Text)
		case c.Type == "image":
			part, err := imagePart(c.Source, fmt.Sprintf("%s.content.%d", at, i))
			if err != nil {
				return dialect.ChatMessage{}, nil, err
			}
			images = append(images, part)
		default:
			return dialect.ChatMessage{}, nil, refusedBlock(fmt.Sprintf("%s.content.%d", at, i), c.Type)
		}
	}
	if len(images) > 0 {
		texts = append(texts, dialect.TextOf(imagesFollow))
	}
	content := dialect.JoinText(texts, "\n\n")
	if b.IsError {
		content = dialect.TextOf("Error: " + content.String())
	}
	return dialect.ChatMessage{Role: "tool", ToolCallID: b.ToolUseID, Content: content}, images, nil
}

func assistantTurn(c content, at string) ([]dialect.ChatMessage, error) {
	blocks, err := blocksOf(c, at)
	if err != nil {
		return nil, err
	}
	texts, calls, err := saidAndCalled(blocks, at)
	if err != nil {
		return nil, err
	}
	text := dialect.JoinText(texts, "")
	thought := thinkingOf(c)
	if text.Empty() && len(calls) == 0 && thought == "" {
		return nil, nil
	}
	turn := dialect.ChatMessage{Role: "assistant", Content: text, ReasoningContent: thought, ToolCalls: calls}
	if len(calls) > 0 && text.Empty() {
		turn.Content = dialect.NoContent{}
	}
	return []dialect.ChatMessage{turn}, nil
}

func saidAndCalled(blocks []block, at string) ([]dialect.Text, []dialect.ChatToolCall, error) {
	var texts []dialect.Text
	var calls []dialect.ChatToolCall
	for i, b := range blocks {
		switch {
		case b.Type == "text" && b.Text != nil:
			texts = append(texts, *b.Text)
		case b.Type == "tool_use":
			if b.ID == "" || b.Name == "" {
				return nil, nil, invalid(fmt.Sprintf("%s.%d", at, i) + ": a tool_use block needs an id and a name")
			}
			arguments := "{}"
			if !null(b.Input) {
				arguments = string(b.Input)
			}
			calls = append(calls, dialect.Call(b.ID, b.Name, dialect.TextOf(arguments)))
		default:
			return nil, nil, refusedBlock(fmt.Sprintf("%s.%d", at, i), b.Type)
		}
	}
	return texts, calls, nil
}
