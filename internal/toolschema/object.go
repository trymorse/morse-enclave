package toolschema

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"slices"

	"morse/backend/internal/jsonx"
)

// why: small nested objects take over 60 times their bytes once read, and every chat of an enclave shares its heap.
// internal/schemacap holds a Morse-hosted model's schemas to tighter limits.
const (
	maxToolBytes = 64 << 10
	maxToolNodes = 4096
	maxToolDepth = 64
)

var errOverCap = errors.New("toolschema: the tool is over a size limit")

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

type reader struct {
	*jsontext.Decoder
	nodes int
}

// why: a decoder reads a bytes.Buffer in place, and copies what any other reader gives it.
func decoderOf(raw []byte) *jsontext.Decoder {
	return jsontext.NewDecoder(bytes.NewBuffer(raw), jsontext.AllowInvalidUTF8(true), jsontext.AllowDuplicateNames(true))
}

func parse(raw []byte) (any, error) {
	if len(raw) > maxToolBytes {
		return nil, errOverCap
	}
	return (&reader{Decoder: decoderOf(raw)}).read()
}

func (r *reader) read() (any, error) {
	kind := r.PeekKind()
	if kind == '{' {
		return r.readObject()
	}
	if kind == '[' {
		return r.readList()
	}
	return readScalar(r.Decoder)
}

func (r *reader) open() error {
	if _, err := r.ReadToken(); err != nil {
		return err
	}
	r.nodes++
	if r.nodes > maxToolNodes || r.StackDepth() > maxToolDepth {
		return errOverCap
	}
	return nil
}

func (r *reader) readObject() (any, error) {
	if err := r.open(); err != nil {
		return nil, err
	}
	o := &object{values: map[string]any{}}
	for r.PeekKind() != '}' {
		name, err := r.ReadToken()
		if err != nil {
			return nil, err
		}
		// why: the token's text is overwritten by the next read.
		key := name.String()
		value, err := r.read()
		if err != nil {
			return nil, err
		}
		o.set(key, value)
	}
	_, err := r.ReadToken()
	return o, err
}

func (r *reader) readList() (any, error) {
	if err := r.open(); err != nil {
		return nil, err
	}
	list := []any{}
	for r.PeekKind() != ']' {
		value, err := r.read()
		if err != nil {
			return nil, err
		}
		list = append(list, value)
	}
	_, err := r.ReadToken()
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
