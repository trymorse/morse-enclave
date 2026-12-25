package schemacap

import (
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// why: a schema can name itself by the address it is compiled under, so whoever compiles one uses this address and
// the cap reads it as the schema's top.
const Address = "urn:morse:arguments"

// why: joining takes time in proportion to both addresses and every reference may need one, so 64 KiB of long
// addresses would cost a tenth of a second; no real $id is near this length.
const longestAddress = 2000

// why: the compiler carries the JSON Schema drafts themselves, so a schema can refer to one without holding it; each
// expands to 109 to 178 objects and arrays (drafts 4 to 2020-12), so a reference to any of them counts as the largest.
const publishedNodes = 178

func isRefKey(key string) bool {
	return key == "$ref" || key == "$dynamicRef" || key == "$recursiveRef"
}

type node struct {
	list       bool
	members    map[string]*node
	resource   *resource
	refs       []written
	compiled   []*node
	outside    int
	references []reference
	resolved   bool
}

type written struct{ key, text string }

type reference struct {
	found []*node
	// why: JSON Schema sends a $dynamicRef to the outermost schema in force that has the same $dynamicAnchor.
	outermost bool
	anchor    string
}

type resource struct {
	top              *node
	address          string
	anchors, dynamic map[string]*node
}

func newResource(address string) *resource {
	return &resource{address: address, anchors: map[string]*node{}, dynamic: map[string]*node{}}
}

type document struct {
	top       *node
	resources map[string][]*node
}

func newDocument(v any, compiled []ResolvedRef) *document {
	d := &document{resources: map[string][]*node{}}
	base := newResource(Address)
	d.top = d.read(v, base)
	d.resources[Address] = append(d.resources[Address], d.top)
	for _, ref := range compiled {
		holder, target := d.top.at(ref.HolderPointer), d.top.at(ref.TargetPointer)
		if holder != nil && target != nil {
			holder.compiled = append(holder.compiled, target)
		}
	}
	return d
}

func (d *document) read(v any, home *resource) *node {
	switch v := v.(type) {
	case map[string]any:
		return d.readObject(v, home)
	case []any:
		n := newNode(home, len(v))
		n.list = true
		for i, child := range v {
			d.hold(n, strconv.Itoa(i), child)
		}
		return n
	}
	return nil
}

func newNode(home *resource, size int) *node {
	n := &node{members: make(map[string]*node, size), resource: home}
	if home.top == nil {
		home.top = n
	}
	return n
}

func (d *document) readObject(object map[string]any, home *resource) *node {
	n := newNode(home, len(object))
	d.name(n, object)
	for key, child := range object {
		if text, ok := child.(string); ok && isRefKey(key) {
			n.refs = append(n.refs, written{key, text})
		}
		d.hold(n, key, child)
	}
	return n
}

func (d *document) hold(n *node, key string, child any) {
	if c := d.read(child, n.resource); c != nil {
		n.members[key] = c
	}
}

func (d *document) name(n *node, object map[string]any) {
	id, _ := object["$id"].(string)
	address, fragment, _ := strings.Cut(id, "#")
	if joined, ok := join(n.resource.address, address); ok && address != "" {
		n.resource = newResource(joined)
		n.resource.top = n
		d.resources[joined] = append(d.resources[joined], n)
	}
	// why: drafts before 2019-09 wrote an anchor as "$id": "#name".
	if name, err := url.PathUnescape(fragment); err == nil {
		n.resource.anchors[name] = n
	}
	if name, ok := object["$anchor"].(string); ok {
		n.resource.anchors[name] = n
	}
	if name, ok := object["$dynamicAnchor"].(string); ok {
		n.resource.anchors[name], n.resource.dynamic[name] = n, n
	}
	if object["$recursiveAnchor"] == true && n.resource.top == n {
		n.resource.dynamic[""] = n
	}
}

// why: RFC 3986 gives a urn no path to be relative to, and the compiler we use then reads every relative address under
// a urn as the urn itself, so "x#/$defs/a" and "#/$defs/a" name one target.
func join(base, address string) (string, bool) {
	if len(base)+len(address) > longestAddress {
		return "", false
	}
	from, err := url.Parse(base)
	if err != nil {
		return "", false
	}
	to, err := url.Parse(address)
	if err != nil {
		return "", false
	}
	joined := from.ResolveReference(to)
	if !to.IsAbs() && from.Opaque != "" {
		joined.Opaque = from.Opaque
	}
	return joined.String(), true
}

func (n *node) at(pointer string) *node {
	if pointer == "" {
		return n
	}
	for token := range strings.SplitSeq(pointer[1:], "/") {
		key := strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		// why: the compiler reads an index with strconv.Atoi, so "/allOf/00" and "/allOf/+0" name "/allOf/0" too.
		if n.list {
			index, err := strconv.Atoi(key)
			if err != nil {
				return nil
			}
			key = strconv.Itoa(index)
		}
		if n = n.members[key]; n == nil {
			return nil
		}
	}
	return n
}

func (d *document) resolve(n *node) {
	if n.resolved {
		return
	}
	n.resolved = true
	for _, ref := range n.refs {
		n.references = append(n.references, d.follow(n, ref))
	}
	for _, target := range n.compiled {
		if !slices.ContainsFunc(n.references, func(r reference) bool { return slices.Contains(r.found, target) }) {
			n.references = append(n.references, reference{found: []*node{target}})
		}
	}
}

func (d *document) follow(n *node, ref written) reference {
	address, fragment, _ := strings.Cut(ref.text, "#")
	pointer, err := url.PathUnescape(fragment)
	if err != nil {
		return reference{}
	}
	tops, outside := d.named(n, address)
	n.outside += outside
	var r reference
	for _, top := range tops {
		target := top.resource.anchors[pointer]
		if pointer == "" || pointer[0] == '/' {
			target = top.at(pointer)
		}
		if target == nil || slices.Contains(r.found, target) {
			continue
		}
		r.found = append(r.found, target)
		if ref.key != "$ref" && target.resource.dynamic[pointer] == target {
			r.outermost, r.anchor = true, pointer
		}
	}
	return r
}

// why: an engine reads "#/…" from the schema's top and JSON Schema reads it from the nearest object with an $id, so
// where the two differ both targets count.
func (d *document) named(n *node, address string) ([]*node, int) {
	if address == "" {
		return []*node{n.resource.top, d.top}, 0
	}
	joined, ok := join(n.resource.address, address)
	if !ok {
		return nil, 0
	}
	if tops := d.resources[joined]; len(tops) > 0 {
		return tops, 0
	}
	if strings.HasPrefix(joined, "https://json-schema.org/") || strings.HasPrefix(joined, "http://json-schema.org/") {
		return nil, publishedNodes
	}
	return nil, 0
}

type expansion struct {
	doc      *document
	visiting map[*node]bool
	scope    []*resource
	nodes    int
	limit    int
}

func (d *document) expanded(limit int) int {
	e := expansion{doc: d, visiting: map[*node]bool{d.top: true}, limit: limit}
	e.walk(d.top)
	return min(e.nodes, limit+1)
}

func (e *expansion) walk(n *node) {
	e.doc.resolve(n)
	e.nodes += 1 + n.outside
	e.scope = append(e.scope, n.resource)
	defer func() { e.scope = e.scope[:len(e.scope)-1] }()
	for _, child := range n.members {
		if e.nodes > e.limit {
			return
		}
		e.walk(child)
	}
	for _, ref := range n.references {
		for _, target := range e.targets(ref) {
			if e.nodes > e.limit {
				return
			}
			e.enter(target)
		}
	}
}

func (e *expansion) targets(ref reference) []*node {
	if ref.outermost {
		for _, r := range e.scope {
			if target := r.dynamic[ref.anchor]; target != nil {
				return []*node{target}
			}
		}
	}
	return ref.found
}

func (e *expansion) enter(target *node) {
	if e.visiting[target] {
		return
	}
	e.visiting[target] = true
	e.walk(target)
	delete(e.visiting, target)
}
