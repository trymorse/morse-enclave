package schemacap

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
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

func Check(where string, schema json.RawMessage) *Over {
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
	if s.hasRef {
		e := expander{root: v, anchors: s.anchors, visiting: map[string]bool{"#": true}, limit: Expanded.Most}
		e.walk(v)
		if e.nodes > Expanded.Most {
			return &Over{where, Expanded, e.nodes}
		}
	}
	return nil
}

type shape struct {
	depth, nodes, pattern int
	hasRef                bool
	anchors               map[string]any
}

func (s *shape) walk(v any, depth int) {
	switch v := v.(type) {
	case map[string]any:
		s.node(depth)
		for key, child := range v {
			s.patterns(key, child)
			s.recordRefOrAnchor(key, child, v)
			s.walk(child, depth+1)
		}
	case []any:
		s.node(depth)
		for _, child := range v {
			s.walk(child, depth+1)
		}
	}
}

func (s *shape) recordRefOrAnchor(key string, child any, parent map[string]any) {
	text, ok := child.(string)
	if !ok {
		return
	}
	switch key {
	case "$ref", "$dynamicRef", "$recursiveRef":
		if strings.HasPrefix(text, "#") {
			s.hasRef = true
		}
	case "$anchor", "$dynamicAnchor":
		if text != "" {
			if s.anchors == nil {
				s.anchors = map[string]any{}
			}
			s.anchors[text] = parent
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

type expander struct {
	root     any
	anchors  map[string]any
	visiting map[string]bool
	nodes    int
	limit    int
}

func (e *expander) walk(v any) {
	if e.nodes > e.limit {
		return
	}
	switch v := v.(type) {
	case map[string]any:
		e.nodes++
		if e.nodes > e.limit {
			return
		}
		e.walkObject(v)
	case []any:
		e.nodes++
		if e.nodes > e.limit {
			return
		}
		for _, child := range v {
			e.walk(child)
			if e.nodes > e.limit {
				return
			}
		}
	}
}

func (e *expander) walkObject(v map[string]any) {
	for key, child := range v {
		if isRefKey(key) {
			if ref, ok := child.(string); ok {
				e.follow(ref)
				if e.nodes > e.limit {
					return
				}
				continue
			}
		}
		e.walk(child)
		if e.nodes > e.limit {
			return
		}
	}
}

func isRefKey(key string) bool {
	return key == "$ref" || key == "$dynamicRef" || key == "$recursiveRef"
}

func (e *expander) follow(ref string) {
	target, canonical, ok := resolveLocalRef(e.root, e.anchors, ref)
	if !ok || e.visiting[canonical] {
		return
	}
	e.visiting[canonical] = true
	e.walk(target)
	delete(e.visiting, canonical)
}

func resolveLocalRef(root any, anchors map[string]any, ref string) (any, string, bool) {
	frag, ok := strings.CutPrefix(ref, "#")
	if !ok {
		return nil, "", false
	}
	if frag == "" {
		return root, "#", true
	}
	unescaped, err := url.PathUnescape(frag)
	if err != nil {
		return nil, "", false
	}
	if !strings.HasPrefix(unescaped, "/") {
		target, found := anchors[unescaped]
		return target, "#anchor:" + unescaped, found
	}
	cur, ok := walkPointer(root, strings.Split(unescaped[1:], "/"))
	if !ok {
		return nil, "", false
	}
	return cur, "#" + unescaped, true
}

func walkPointer(cur any, tokens []string) (any, bool) {
	for _, raw := range tokens {
		tok := strings.ReplaceAll(strings.ReplaceAll(raw, "~1", "/"), "~0", "~")
		next, ok := stepPointer(cur, tok)
		if !ok {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

func stepPointer(cur any, tok string) (any, bool) {
	switch c := cur.(type) {
	case map[string]any:
		next, ok := c[tok]
		return next, ok
	case []any:
		if len(tok) > 1 && tok[0] == '0' {
			return nil, false
		}
		idx, err := strconv.Atoi(tok)
		if err != nil || idx < 0 || idx >= len(c) {
			return nil, false
		}
		return c[idx], true
	default:
		return nil, false
	}
}
