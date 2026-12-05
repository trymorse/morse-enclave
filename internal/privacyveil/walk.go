package privacyveil

import (
	"encoding/json"
	"maps"
	"slices"
)

// identifierKeys name values that identify rather than say, which substitution leaves alone and no check reads: ids,
// roles, types, models, and the names of tools and functions (Section 4).
var identifierKeys = map[string]bool{
	"id": true, "type": true, "role": true, "model": true, "name": true, "object": true,
	"tool_call_id": true, "tool_use_id": true, "call_id": true,
	"required": true, "$ref": true, "$schema": true, "format": true,
	"media_type": true, "mime_type": true, "mimeType": true, "detail": true,
}

// mediaKeys hold the parts a veil sends as written, which no check reads: their bytes are media, not text.
var mediaKeys = map[string]bool{
	"image_url": true, "input_audio": true, "video_url": true, "audio": true, "url": true,
	"file_data": true, "file_id": true, "fileData": true, "fileUri": true, "file_uri": true,
	"inlineData": true, "inline_data": true, "source": true,
}

// dataKeys hold a tool call's arguments or result as an object, whose keys and values are all the caller's data:
// Anthropic's input, Gemini's args and response, and an object-valued arguments.
var dataKeys = map[string]bool{"input": true, "args": true, "arguments": true, "response": true}

var valueKeys = map[string]bool{"description": true, "title": true, "enum": true, "const": true, "default": true, "examples": true}

var schemaMaps = map[string]bool{"properties": true, "patternProperties": true, "$defs": true, "definitions": true, "dependentSchemas": true}

type reading uint8

const (
	asBody reading = iota
	asValue
	asData
)

func walk(x any, as reading, text func(string) string, number func(n string, written bool) string) any {
	switch t := x.(type) {
	case string:
		return text(t)
	case json.Number:
		if changed := number(t.String(), as != asBody); changed != t.String() {
			return changed
		}
	case []any:
		for i := range t {
			t[i] = walk(t[i], as, text, number)
		}
	case map[string]any:
		keys := slices.Sorted(maps.Keys(t))
		if as == asData {
			out := make(map[string]any, len(t))
			for _, k := range keys {
				out[text(k)] = walk(t[k], asData, text, number)
			}
			return out
		}
		for _, k := range keys {
			named, isMap := t[k].(map[string]any)
			switch {
			case dataKeys[k]:
				t[k] = walk(t[k], asData, text, number)
			case as == asValue:
				t[k] = walk(t[k], asValue, text, number)
			case schemaMaps[k] && isMap:
				for _, name := range slices.Sorted(maps.Keys(named)) {
					named[name] = walk(named[name], asBody, text, number)
				}
			case identifierKeys[k], mediaKeys[k]:
			case valueKeys[k]:
				t[k] = walk(t[k], asValue, text, number)
			default:
				t[k] = walk(t[k], asBody, text, number)
			}
		}
	}
	return x
}

func Unread(key string) bool { return identifierKeys[key] || mediaKeys[key] }

func keepNumber(read func(string) string) func(string, bool) string {
	return func(n string, _ bool) string {
		read(n)
		return n
	}
}

func Rewrite(x any, text, bound func(string) string) any {
	return walk(x, asBody, text, func(n string, written bool) string {
		if written {
			return text(n)
		}
		return bound(n)
	})
}
