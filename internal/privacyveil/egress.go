package privacyveil

import "errors"

// ErrLeak is a body that still holds a detail its veil replaced.
var ErrLeak = errors.New("privacyveil: a veiled detail is still in the body")

// HoldsJSON reports whether body, decoded as JSON, still holds a detail the veil replaced: in a string or a number,
// but in an identifier or a media part, and in every key and value of a tool call's arguments, including arguments
// written as a string of JSON, whose escapes could hide a value. A body that is not JSON is read as text.
func (v *Veil) HoldsJSON(body []byte) bool {
	if v.Empty() {
		return false
	}
	root, ok := decodeJSON(body)
	if !ok {
		return v.Holds(string(body))
	}
	held := false
	var read func(string) string
	read = func(s string) string {
		held = held || v.Holds(s)
		if _, inner, ok := embeddedJSON(s); ok {
			walk(inner, asData, read, keepNumber(read))
		}
		return s
	}
	walk(root, asBody, read, keepNumber(read))
	return held
}

// Egress is a check for a body about to leave: ErrLeak when it holds a detail.
func (v *Veil) Egress(body []byte) error {
	if v.HoldsJSON(body) {
		return ErrLeak
	}
	return nil
}
