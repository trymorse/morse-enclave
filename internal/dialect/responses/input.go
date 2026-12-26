package responses

import (
	"encoding/json"
	"fmt"
	"strings"

	"morse/backend/internal/apierr"
	"morse/backend/internal/dataurl"
	"morse/backend/internal/dialect"
)

// A tool call item joins the assistant message before it, since Chat Completions carries a turn's calls on its
// why: Chat Completions carries a turn's tool calls on its assistant message, so a call item joins the message at
// index calling, which is -1 when the last message is not one a call joins.
type conversation struct {
	out      []dialect.ChatMessage
	calling  int
	pending  []string
	attached []string
	shown    []dialect.ChatPart
}

func conversationOf(instructions json.RawMessage, in input) ([]dialect.ChatMessage, error) {
	c := conversation{calling: -1}
	if !null(instructions) {
		var text string
		if json.Unmarshal(instructions, &text) != nil {
			return nil, invalid("instructions", "instructions must be a string.")
		}
		c.add(dialect.ChatMessage{Role: "system", Content: dialect.TextOf(text)})
	}
	var items itemsInput
	switch in := in.(type) {
	case nil:
		return nil, invalid("input", "Missing required parameter: 'input'.")
	case unfitInput:
		return nil, invalid("input", "input must be a string or an array of input items.")
	case textInput:
		c.add(dialect.ChatMessage{Role: "user", Content: in.text})
		return c.out, nil
	case itemsInput:
		items = in
	}
	for i, it := range items {
		if err := c.item(it, fmt.Sprintf("input[%d]", i)); err != nil {
			return nil, err
		}
	}
	c.flushToolImages()
	c.flushThought()
	return c.out, nil
}

func (c *conversation) flushThought() {
	if c.calling >= 0 && len(c.attached) > 0 {
		c.out[c.calling].ReasoningContent = strings.Join(c.attached, "")
	}
	c.attached = nil
}

func (c *conversation) flushToolImages() {
	if len(c.shown) == 0 {
		return
	}
	c.flushThought()
	c.out = append(c.out, dialect.ChatMessage{Role: "user", Content: dialect.PartsContent(c.shown)})
	c.shown = nil
	c.calling = -1
}

func (c *conversation) attachThought() {
	if c.calling < 0 || len(c.pending) == 0 {
		return
	}
	c.attached = append(c.attached, c.pending...)
	c.pending = nil
}

func (c *conversation) add(m dialect.ChatMessage) {
	if m.Role != "tool" {
		c.flushToolImages()
	}
	c.flushThought()
	c.out = append(c.out, m)
	c.calling = -1
	if m.Role == "assistant" {
		c.calling = len(c.out) - 1
		c.attachThought()
	}
	c.pending = nil
}

func (c *conversation) item(it item, at string) error {
	switch it.Type {
	case "message", "":
		return c.message(it, at)
	case "reasoning":
		c.pending = it.appendReasoned(c.pending)
		return nil
	case "function_call":
		if it.Arguments == nil {
			return invalid(at+".arguments", "Missing required parameter: 'arguments'.")
		}
		return c.call(it, at, *it.Arguments)
	case "custom_tool_call":
		if it.Input == nil {
			return invalid(at+".input", "Missing required parameter: 'input'.")
		}
		arguments, _ := json.Marshal(map[string]string{"input": *it.Input})
		return c.call(it, at, dialect.TextOf(string(arguments)))
	case "function_call_output", "custom_tool_call_output":
		return c.output(it, at)
	case "item_reference":
		return unsupported(at, "item_reference is not supported: Morse keeps no items to refer to. Send the item itself, as a client does when its request sets store: false.")
	}
	return unsupported(at+".type", fmt.Sprintf("An input item of type %s is not supported: Morse takes message, function_call, function_call_output, custom_tool_call, custom_tool_call_output, and reasoning items.", it.Type))
}

// why: a Responses reasoning item comes before the message or tool call it led to, with its text in summary parts and,
// from an open model's host, in reasoning_text content parts.
func (it item) appendReasoned(dst []string) []string {
	dst = appendThoughtParts(dst, it.Summary)
	var content []contentPart
	switch c := it.Content.(type) {
	case partsList:
		content = c
	case unfitParts:
		content = c
	case nil, textParts:
	}
	return appendThoughtParts(dst, content)
}

func appendThoughtParts(dst []string, list []contentPart) []string {
	for _, p := range list {
		if (p.Type == "summary_text" || p.Type == "reasoning_text") && p.Text != nil {
			if s := p.Text.String(); s != "" {
				dst = append(dst, s)
			}
		}
	}
	return dst
}

func (c *conversation) call(it item, at string, arguments dialect.Text) error {
	if it.CallID == "" || it.Name == "" {
		return invalid(at, "A tool call item needs a call_id and a name.")
	}
	if c.calling < 0 {
		c.add(dialect.ChatMessage{Role: "assistant", Content: dialect.NoContent{}})
	} else {
		c.attachThought()
	}
	name := it.Name
	if it.Namespace != "" {
		name = qualified{namespace: it.Namespace, name: it.Name}.flat()
	}
	c.out[c.calling].ToolCalls = append(c.out[c.calling].ToolCalls, dialect.Call(it.CallID, name, arguments))
	return nil
}

const (
	imagesOfCall = "The image output of tool call %s:"
	imagesFollow = "[This tool returned image output. It is attached in the next message.]"
)

func (c *conversation) output(it item, at string) error {
	if it.CallID == "" {
		return invalid(at+".call_id", "Missing required parameter: 'call_id'.")
	}
	var text dialect.Text
	var images []dialect.ChatPart
	if output, ok := it.Output.(textParts); ok {
		text = output.text
	} else {
		var err error
		if text, images, err = outputParts(it.Output, at); err != nil {
			return err
		}
	}
	c.add(dialect.ChatMessage{Role: "tool", ToolCallID: it.CallID, Content: text})
	if len(images) > 0 {
		c.shown = append(append(c.shown, dialect.TextPart{Text: dialect.TextOf(fmt.Sprintf(imagesOfCall, it.CallID))}), images...)
	}
	return nil
}

func outputParts(output parts, at string) (dialect.Text, []dialect.ChatPart, error) {
	list, err := partsOf(output, at+".output")
	if err != nil {
		return dialect.Text{}, nil, err
	}
	texts := make([]dialect.Text, 0, len(list)+1)
	var images []dialect.ChatPart
	for i, p := range list {
		where := fmt.Sprintf("%s.output[%d]", at, i)
		switch {
		case (p.Type == "input_text" || p.Type == "output_text") && p.Text != nil:
			texts = append(texts, *p.Text)
		case p.Type == "input_image":
			image, err := imageOf(p, where)
			if err != nil {
				return dialect.Text{}, nil, err
			}
			images = append(images, image)
		default:
			return dialect.Text{}, nil, unsupported(where, fmt.Sprintf("A tool output part of type %s is not supported: Morse takes input_text, output_text, and input_image (as a base64 data URL) in a tool output.", p.Type))
		}
	}
	if len(images) > 0 {
		texts = append(texts, dialect.TextOf(imagesFollow))
	}
	return dialect.JoinText(texts, "\n\n"), images, nil
}

func partsOf(p parts, at string) ([]contentPart, error) {
	if list, ok := p.(partsList); ok {
		return list, nil
	}
	return nil, invalid(at, "Content must be a string or an array of content parts.")
}

var roles = map[string]string{"user": "user", "assistant": "assistant", "system": "system", "developer": "system"}

func (c *conversation) message(it item, at string) error {
	role, ok := roles[it.Role]
	if !ok {
		return invalid(at+".role", "role must be one of user, assistant, system, and developer.")
	}
	if content, ok := it.Content.(textParts); ok {
		c.text(role, content.text)
		return nil
	}
	list, err := partsOf(it.Content, at+".content")
	if err != nil {
		return err
	}
	if role != "user" {
		return c.saidText(it, role, list, at)
	}
	out := make([]dialect.ChatPart, 0, len(list))
	for i, p := range list {
		where := fmt.Sprintf("%s.content[%d]", at, i)
		switch p.Type {
		case "input_text":
			if p.Text == nil {
				return invalid(where+".text", "Missing required parameter: 'text'.")
			}
			out = append(out, dialect.TextPart{Text: *p.Text})
		case "input_image":
			image, err := imageOf(p, where)
			if err != nil {
				return err
			}
			out = append(out, image)
		default:
			return unsupported(where, fmt.Sprintf("A user message part of type %s is not supported: Morse takes input_text and input_image (as a base64 data URL).", p.Type))
		}
	}
	c.add(dialect.ChatMessage{Role: "user", Content: dialect.PartsContent(out)})
	return nil
}

func (c *conversation) saidText(it item, role string, list []contentPart, at string) error {
	texts := make([]dialect.Text, 0, len(list))
	for i, p := range list {
		switch {
		case p.Type == "refusal" && p.Refusal != nil:
			texts = append(texts, *p.Refusal)
		case (p.Type == "input_text" || p.Type == "output_text") && p.Text != nil:
			texts = append(texts, *p.Text)
		default:
			return unsupported(fmt.Sprintf("%s.content[%d]", at, i), fmt.Sprintf("A %s message part of type %s is not supported: Morse takes text in a %s message.", it.Role, p.Type, it.Role))
		}
	}
	c.text(role, dialect.JoinText(texts, ""))
	return nil
}

func (c *conversation) text(role string, text dialect.Text) {
	if role == "assistant" && c.calling >= 0 {
		if _, none := c.out[c.calling].Content.(dialect.NoContent); none {
			c.out[c.calling].Content = text
			c.attachThought()
			return
		}
	}
	c.add(dialect.ChatMessage{Role: role, Content: text})
}

func imageOf(p contentPart, at string) (dialect.ChatPart, error) {
	switch {
	case p.FileID != "":
		return nil, unsupported(at+".file_id", "An image by file_id is not supported: Morse keeps no files. Attach the image as a base64 data URL in image_url.")
	case !strings.HasPrefix(strings.ToLower(p.ImageURL), "data:"):
		return nil, unsupported(at+".image_url", "An image linked by URL is not supported: attach the image as a base64 data URL.")
	}
	if mediaType, ok := dataurl.CheckImageDataURL(p.ImageURL); !ok {
		what := "an unsupported or non-base64 data URL"
		if mediaType != "" {
			what = mediaType
		}
		param := at + ".image_url"
		return nil, apierr.Invalid(400, "unsupported_input",
			fmt.Sprintf("Image part %s carries %s, which is not a supported image type. Send a base64 data URL with image/png, image/jpeg, image/webp, or image/gif.", param, what)).Naming(param)
	}
	return dialect.ImagePart{URL: p.ImageURL, Detail: p.Detail}, nil
}
