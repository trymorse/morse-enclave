package schemacap

import (
	"bytes"
	"encoding/json"
	"fmt"
	"unicode/utf8"
)

type Limit struct {
	Name string
	Most int
	what string
}

// why: MORS-5262 fix 5. SGLang compiles a response schema or tool parameters into a grammar with no limit of its own,
// so one pathological schema could stall the engine every caller of a pod shares.
var (
	Bytes    = Limit{"bytes", 64 << 10, "bytes long"}
	Depth    = Limit{"depth", 32, "objects and arrays deep"}
	Nodes    = Limit{"nodes", 2000, "objects and arrays"}
	Pattern  = Limit{"pattern", 1000, "characters in one pattern"}
	Expanded = Limit{"expanded", 2000, "objects and arrays after expanding references"}
)

type Over struct {
	Where string
	Limit Limit
	Found int
}

func (o *Over) Error() string {
	return fmt.Sprintf("%s has %d %s; the limit is %d.", o.Where, o.Found, o.Limit.what, o.Limit.Most)
}

type ResolvedRef struct{ HolderPointer, TargetPointer string }

func Check(where string, schema json.RawMessage) *Over {
	return CheckResolved(where, schema, nil)
}

func CheckResolved(where string, schema json.RawMessage, compiled []ResolvedRef) *Over {
	if len(schema) > Bytes.Most {
		return &Over{where, Bytes, len(schema)}
	}
	d := json.NewDecoder(bytes.NewReader(schema))
	d.UseNumber()
	var v any
	if d.Decode(&v) != nil {
		return nil
	}
	var s shape
	s.walk(v, 1)
	for _, c := range []struct {
		limit Limit
		found int
	}{{Depth, s.depth}, {Nodes, s.nodes}, {Pattern, s.pattern}} {
		if c.found > c.limit.Most {
			return &Over{where, c.limit, c.found}
		}
	}
	if !s.refers {
		return nil
	}
	if found := newDocument(v, compiled).expanded(Expanded.Most); found > Expanded.Most {
		return &Over{where, Expanded, found}
	}
	return nil
}

type shape struct {
	depth, nodes, pattern int
	refers                bool
}

func (s *shape) walk(v any, depth int) {
	switch v := v.(type) {
	case map[string]any:
		s.node(depth)
		for key, child := range v {
			s.patterns(key, child)
			s.refers = s.refers || isRefKey(key)
			s.walk(child, depth+1)
		}
	case []any:
		s.node(depth)
		for _, child := range v {
			s.walk(child, depth+1)
		}
	}
}

func (s *shape) patterns(key string, v any) {
	if p, ok := v.(string); ok && key == "pattern" {
		s.pattern = max(s.pattern, utf8.RuneCountInString(p))
	}
	if props, ok := v.(map[string]any); ok && key == "patternProperties" {
		for p := range props {
			s.pattern = max(s.pattern, utf8.RuneCountInString(p))
		}
	}
}

func (s *shape) node(depth int) {
	s.nodes++
	s.depth = max(s.depth, depth)
}
