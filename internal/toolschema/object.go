package toolschema

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"slices"

	"morse/backend/internal/jsonx"
)

// why: the model reads a tool's schema as text and writes its arguments in the order the schema names them, so sorted
// names would change what it writes.
type object struct {
	names  []string
	values map[string]any
}

func (o *object) set(name string, value any) {
	if _, has := o.values[name]; !has {
		o.names = append(o.names, name)
	}
	o.values[name] = value
}

func (o *object) drop(name string) {
	delete(o.values, name)
	o.names = slices.DeleteFunc(o.names, func(n string) bool { return n == name })
}

func (o *object) retain(keep func(name string, value any) bool) bool {
	before := len(o.names)
	o.names = slices.DeleteFunc(o.names, func(name string) bool {
		if keep(name, o.values[name]) {
			return false
		}
		delete(o.values, name)
		return true
	})
	return len(o.names) < before
}

func (o *object) rename(from, to string) {
	o.names[slices.Index(o.names, from)] = to
	o.values[to] = o.values[from]
	delete(o.values, from)
}

func parse(raw []byte) (any, error) {
	return read(jsontext.NewDecoder(bytes.NewReader(raw), jsontext.AllowInvalidUTF8(true), jsontext.AllowDuplicateNames(true)))
}

func read(d *jsontext.Decoder) (any, error) {
	kind := d.PeekKind()
	if kind == '{' {
		return readObject(d)
	}
	if kind == '[' {
		return readList(d)
	}
	return readScalar(d)
}

func readObject(d *jsontext.Decoder) (any, error) {
	if _, err := d.ReadToken(); err != nil {
		return nil, err
	}
	o := &object{values: map[string]any{}}
	for d.PeekKind() != '}' {
		name, err := d.ReadToken()
		if err != nil {
			return nil, err
		}
		// why: the token's text is overwritten by the next read.
		key := name.String()
		value, err := read(d)
		if err != nil {
			return nil, err
		}
		o.set(key, value)
	}
	_, err := d.ReadToken()
	return o, err
}

func readList(d *jsontext.Decoder) (any, error) {
	if _, err := d.ReadToken(); err != nil {
		return nil, err
	}
	list := []any{}
	for d.PeekKind() != ']' {
		value, err := read(d)
		if err != nil {
			return nil, err
		}
		list = append(list, value)
	}
	_, err := d.ReadToken()
	return list, err
}

func readScalar(d *jsontext.Decoder) (any, error) {
	token, err := d.ReadToken()
	if err != nil {
		return nil, err
	}
	kind := token.Kind()
	if kind == '"' {
		return token.String(), nil
	}
	if kind == '0' {
		return json.Number(token.String()), nil
	}
	if kind == 'n' {
		return nil, nil
	}
	return token.Bool(), nil
}

func write(out []byte, value any) []byte {
	switch value := value.(type) {
	case *object:
		out = append(out, '{')
		for i, name := range value.names {
			if i > 0 {
				out = append(out, ',')
			}
			out = append(append(out, jsonx.Encode(name)...), ':')
			out = write(out, value.values[name])
		}
		return append(out, '}')
	case []any:
		out = append(out, '[')
		for i, item := range value {
			if i > 0 {
				out = append(out, ',')
			}
			out = write(out, item)
		}
		return append(out, ']')
	default:
		return append(out, jsonx.Encode(value)...)
	}
}
