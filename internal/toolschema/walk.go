package toolschema

import (
	"encoding/json/jsontext"
	"slices"
)

const maxWalkDepth = 64

func WalkToolsSchemas(raw []byte, visit func(keyword string)) int {
	w := walker{decoderOf(raw), visit}
	if w.PeekKind() != '[' {
		return 0
	}
	tools := 0
	if err := w.list(func() error {
		tools++
		return w.schemaAt("function", "parameters")
	}); err != nil {
		return 0
	}
	return tools
}

func WalkResponseFormatSchema(raw []byte, visit func(keyword string)) {
	w := walker{decoderOf(raw), visit}
	_ = w.schemaAt("json_schema", "schema")
}

// why: a refused request is walked while its whole body is held, so the walk reads the schema in one pass and keeps
// nothing but its place, at most maxWalkDepth schemas deep.
type walker struct {
	*jsontext.Decoder
	visit func(keyword string)
}

func (w walker) object(member func(name string) error) error {
	if w.PeekKind() != '{' {
		return w.SkipValue()
	}
	if _, err := w.ReadToken(); err != nil {
		return err
	}
	for w.PeekKind() != '}' {
		name, err := w.ReadToken()
		if err != nil {
			return err
		}
		if err := member(name.String()); err != nil {
			return err
		}
	}
	_, err := w.ReadToken()
	return err
}

func (w walker) list(item func() error) error {
	if _, err := w.ReadToken(); err != nil {
		return err
	}
	for w.PeekKind() != ']' {
		if err := item(); err != nil {
			return err
		}
	}
	_, err := w.ReadToken()
	return err
}

func (w walker) schemaAt(path ...string) error {
	if len(path) == 0 {
		return w.schema(0)
	}
	return w.object(func(name string) error {
		if name != path[0] {
			return w.SkipValue()
		}
		return w.schemaAt(path[1:]...)
	})
}

func (w walker) schema(depth int) error {
	if depth >= maxWalkDepth {
		return w.SkipValue()
	}
	return w.object(func(name string) error {
		w.visit(name)
		return w.under(name, depth+1)
	})
}

func (w walker) under(keyword string, depth int) error {
	switch kind := w.PeekKind(); {
	case kind == '{' && slices.Contains(schemaKeys, keyword):
		return w.schema(depth)
	case kind == '{' && slices.Contains(schemaMapKeys, keyword):
		return w.object(func(string) error { return w.schema(depth) })
	case kind == '[' && slices.Contains(schemaListKeys, keyword):
		return w.list(func() error { return w.schema(depth) })
	default:
		return w.SkipValue()
	}
}
