package schemacap

import (
	"net/url"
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

// why: a unique-$id schema within 64 KiB and Expanded.Most visits stays under 8 target walks per expanded node, so
// capping total target walks bounds repeated-$id cycles and deep pointer fan-out without refusing valid schemas.
const walksPerNode = 8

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
	hasAnchor        bool
	hasRecursive     bool
}

func newResource(address string) *resource {
	return &resource{address: address, anchors: map[string]*node{}, dynamic: map[string]*node{}}
}

type lookupKey struct {
	top     *node
	address string
	pointer string
}

type resolvedTarget struct {
	found   []*node
	dynamic bool
}

type trieNode struct {
	nodes    []*node
	expanded bool
	obj      map[string]*trieNode
	list     map[int]*trieNode
}

type joinKey struct{ base, address string }

type joinVal struct {
	joined string
	ok     bool
}

type document struct {
	top                *node
	resources          map[string][]*node
	branchResources    map[string][]*node
	recursiveResources []*resource
	recursiveAddr      map[string]bool
	anchorResources    []*resource
	anchorIndex        map[string]map[string][]*node
	tries              map[string]*trieNode
	cache              map[lookupKey]resolvedTarget
	joined             map[joinKey]joinVal
	hasDynamic         bool
}

func newDocument(v any, compiled []ResolvedRef) *document {
	d := &document{
		resources:       map[string][]*node{},
		branchResources: map[string][]*node{},
		recursiveAddr:   map[string]bool{},
		tries:           map[string]*trieNode{},
		cache:           map[lookupKey]resolvedTarget{},
		joined:          map[joinKey]joinVal{},
	}
	base := newResource(Address)
	d.top = d.read(v, base)
	if d.top != nil && (d.top.resource == base || d.top.resource.address != Address) {
		d.resources[Address] = append(d.resources[Address], d.top)
		if len(d.top.members) > 0 {
			d.branchResources[Address] = append(d.branchResources[Address], d.top)
		}
		if d.top.resource.dynamic[""] == d.top {
			d.recursiveAddr[Address] = true
		}
	}
	for _, r := range d.recursiveResources {
		if r.dynamic[""] == r.top {
			d.recursiveAddr[r.address] = true
		}
	}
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
	namedAddr := d.name(n, object)
	for key, child := range object {
		if text, ok := child.(string); ok && isRefKey(key) {
			n.refs = append(n.refs, written{key, text})
		}
		d.hold(n, key, child)
	}
	if namedAddr != "" && len(n.members) > 0 {
		d.branchResources[namedAddr] = append(d.branchResources[namedAddr], n)
	}
	return n
}

func (d *document) hold(n *node, key string, child any) {
	if c := d.read(child, n.resource); c != nil {
		n.members[key] = c
	}
}

func (d *document) recordAnchor(r *resource, name string, target *node) {
	r.anchors[name] = target
	if name != "" && name[0] != '/' && !r.hasAnchor {
		r.hasAnchor = true
		d.anchorResources = append(d.anchorResources, r)
	}
}

func (d *document) recordRecursive(r *resource) {
	if !r.hasRecursive {
		r.hasRecursive = true
		d.recursiveResources = append(d.recursiveResources, r)
	}
}

func (d *document) name(n *node, object map[string]any) string {
	id, _ := object["$id"].(string)
	address, fragment, _ := strings.Cut(id, "#")
	namedAddr := ""
	if joined, ok := d.joinAddress(n.resource.address, address); ok && address != "" {
		n.resource = newResource(joined)
		n.resource.top = n
		d.resources[joined] = append(d.resources[joined], n)
		namedAddr = joined
	}
	// why: drafts before 2019-09 wrote an anchor as "$id": "#name".
	if fragment != "" {
		if name, err := url.PathUnescape(fragment); err == nil {
			d.recordAnchor(n.resource, name, n)
		}
	}
	if name, ok := object["$anchor"].(string); ok {
		d.recordAnchor(n.resource, name, n)
	}
	if name, ok := object["$dynamicAnchor"].(string); ok {
		d.recordAnchor(n.resource, name, n)
		n.resource.dynamic[name] = n
		if name == "" && n.resource.top == n {
			d.recordRecursive(n.resource)
		}
		d.hasDynamic = true
	}
	if object["$recursiveAnchor"] == true && n.resource.top == n {
		n.resource.dynamic[""] = n
		d.recordRecursive(n.resource)
		d.hasDynamic = true
	}
	return namedAddr
}

func (d *document) joinAddress(base, address string) (string, bool) {
	key := joinKey{base: base, address: address}
	if cached, ok := d.joined[key]; ok {
		return cached.joined, cached.ok
	}
	joined, ok := join(base, address)
	d.joined[key] = joinVal{joined: joined, ok: ok}
	return joined, ok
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

func pointerTokens(pointer string) []string {
	if pointer == "" {
		return nil
	}
	parts := strings.Split(pointer[1:], "/")
	for i, token := range parts {
		parts[i] = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
	}
	return parts
}

func parseListIndex(key string) (int, bool) {
	index, err := strconv.Atoi(key)
	return index, err == nil && index >= 0
}

func (n *node) at(pointer string) *node {
	return n.atTokens(pointerTokens(pointer))
}

func (n *node) atTokens(tokens []string) *node {
	for _, key := range tokens {
		// why: the compiler reads an index with strconv.Atoi, so "/allOf/00" and "/allOf/+0" name "/allOf/0" too.
		if n.list {
			index, ok := parseListIndex(key)
			if !ok {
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

func (d *document) resolve(n *node, e *expansion) {
	if n.resolved {
		return
	}
	n.resolved = true
	for _, ref := range n.refs {
		n.references = append(n.references, d.follow(n, ref, e))
		if e.over() {
			return
		}
	}
	if len(n.compiled) == 0 {
		return
	}
	seen := map[*node]bool{}
	for _, r := range n.references {
		for _, target := range r.found {
			e.walks++
			if e.over() {
				return
			}
			seen[target] = true
		}
	}
	for _, target := range n.compiled {
		if !seen[target] {
			seen[target] = true
			n.references = append(n.references, reference{found: []*node{target}})
		}
	}
}

func (d *document) follow(n *node, ref written, e *expansion) reference {
	address, fragment, _ := strings.Cut(ref.text, "#")
	pointer, err := url.PathUnescape(fragment)
	if err != nil {
		return reference{}
	}
	key, tops, outside := d.targetKey(n, address, pointer)
	n.outside += outside
	if len(tops) == 0 {
		return reference{}
	}
	res, ok := d.cache[key]
	if !ok {
		res = d.resolveTarget(key, tops, pointer, e)
		if e.over() {
			return reference{}
		}
		d.cache[key] = res
	}
	if ref.key != "$ref" && res.dynamic {
		return reference{found: res.found, outermost: true, anchor: pointer}
	}
	return reference{found: res.found}
}

// why: an engine reads "#/…" from the schema's top and JSON Schema reads it from the nearest object with an $id, so
// where the two differ both targets count.
func (d *document) targetKey(n *node, address, pointer string) (lookupKey, []*node, int) {
	if address == "" {
		if n.resource.top == d.top {
			return lookupKey{top: d.top, pointer: pointer}, []*node{d.top}, 0
		}
		return lookupKey{top: n.resource.top, pointer: pointer}, []*node{n.resource.top, d.top}, 0
	}
	joined, ok := d.joinAddress(n.resource.address, address)
	if !ok {
		return lookupKey{}, nil, 0
	}
	if tops := d.resources[joined]; len(tops) > 0 {
		return lookupKey{address: joined, pointer: pointer}, tops, 0
	}
	if strings.HasPrefix(joined, "https://json-schema.org/") || strings.HasPrefix(joined, "http://json-schema.org/") {
		return lookupKey{}, nil, publishedNodes
	}
	return lookupKey{}, nil, 0
}

func (d *document) resolveTarget(key lookupKey, tops []*node, pointer string, e *expansion) resolvedTarget {
	if pointer == "" {
		return d.resolveEmpty(key, tops, e)
	}
	if len(tops) <= 2 {
		return d.resolveDirect(tops, pointer, e)
	}
	if pointer[0] == '/' {
		return d.resolvePointer(key.address, pointer, e)
	}
	return d.resolveAnchor(key.address, pointer, e)
}

func (d *document) resolveEmpty(key lookupKey, tops []*node, e *expansion) resolvedTarget {
	if key.address != "" {
		e.walks++
		return resolvedTarget{found: tops, dynamic: d.recursiveAddr[key.address]}
	}
	dyn := false
	for _, top := range tops {
		e.walks++
		if e.over() {
			return resolvedTarget{}
		}
		if top.resource.dynamic[""] == top {
			dyn = true
		}
	}
	return resolvedTarget{found: tops, dynamic: dyn}
}

func (d *document) resolveDirect(tops []*node, pointer string, e *expansion) resolvedTarget {
	isPointer := pointer[0] == '/'
	var tokens []string
	if isPointer {
		tokens = pointerTokens(pointer)
	}
	var found []*node
	for _, top := range tops {
		e.walks++
		if e.over() {
			return resolvedTarget{}
		}
		target := top.resource.anchors[pointer]
		if isPointer {
			target = top.atTokens(tokens)
		}
		if target != nil {
			found = append(found, target)
		}
	}
	return resolvedTarget{found: found, dynamic: d.anyDynamic(found, pointer, e)}
}

func (d *document) resolvePointer(address, pointer string, e *expansion) resolvedTarget {
	tops := d.branchResources[address]
	if len(tops) == 0 {
		e.walks++
		return resolvedTarget{}
	}
	if len(tops) <= 2 {
		return d.resolveDirect(tops, pointer, e)
	}
	found := d.trieFor(address).walk(pointerTokens(pointer), e)
	if e.over() {
		return resolvedTarget{}
	}
	return resolvedTarget{found: found, dynamic: d.anyDynamic(found, pointer, e)}
}

func (d *document) resolveAnchor(address, pointer string, e *expansion) resolvedTarget {
	if d.anchorIndex == nil {
		d.buildAnchorIndex()
	}
	found := d.anchorIndex[address][pointer]
	if len(found) == 0 {
		e.walks++
		return resolvedTarget{}
	}
	return resolvedTarget{found: found, dynamic: d.anyDynamic(found, pointer, e)}
}

func (d *document) anyDynamic(found []*node, pointer string, e *expansion) bool {
	if !d.hasDynamic {
		return false
	}
	for _, target := range found {
		e.walks++
		if e.over() {
			return false
		}
		if target.resource.dynamic[pointer] == target {
			return true
		}
	}
	return false
}

func (d *document) buildAnchorIndex() {
	d.anchorIndex = map[string]map[string][]*node{}
	add := func(address string, r *resource) {
		byName := d.anchorIndex[address]
		if byName == nil {
			byName = map[string][]*node{}
			d.anchorIndex[address] = byName
		}
		for name, target := range r.anchors {
			if name != "" && name[0] != '/' {
				byName[name] = append(byName[name], target)
			}
		}
	}
	for _, r := range d.anchorResources {
		add(r.address, r)
	}
	if d.top != nil && d.top.resource.hasAnchor && d.top.resource.address != Address {
		add(Address, d.top.resource)
	}
}

func (d *document) trieFor(address string) *trieNode {
	if root := d.tries[address]; root != nil {
		return root
	}
	root := &trieNode{nodes: d.branchResources[address]}
	d.tries[address] = root
	return root
}

func (t *trieNode) walk(tokens []string, e *expansion) []*node {
	cur := []*trieNode{t}
	for _, token := range tokens {
		cur = stepTrie(cur, token, e)
		if len(cur) == 0 || e.over() {
			return nil
		}
	}
	var found []*node
	for _, nodeSet := range cur {
		found = append(found, nodeSet.nodes...)
	}
	return found
}

func stepTrie(cur []*trieNode, token string, e *expansion) []*trieNode {
	index, isIndex := parseListIndex(token)
	var next []*trieNode
	for _, t := range cur {
		e.walks++
		if e.over() {
			return nil
		}
		t.expand(e)
		if e.over() {
			return nil
		}
		if child := t.obj[token]; child != nil {
			next = append(next, child)
		}
		if isIndex {
			if child := t.list[index]; child != nil {
				next = append(next, child)
			}
		}
	}
	return next
}

func (t *trieNode) expand(e *expansion) {
	if t.expanded {
		return
	}
	t.expanded = true
	for _, n := range t.nodes {
		if len(n.members) == 0 {
			e.walks++
			if e.over() {
				return
			}
			continue
		}
		for key, child := range n.members {
			e.walks++
			if e.over() {
				return
			}
			t.addChild(n.list, key, child)
		}
	}
}

func (t *trieNode) addChild(isList bool, key string, child *node) {
	if isList {
		index, ok := parseListIndex(key)
		if !ok {
			return
		}
		if t.list == nil {
			t.list = map[int]*trieNode{}
		}
		next := t.list[index]
		if next == nil {
			next = &trieNode{}
			t.list[index] = next
		}
		next.nodes = append(next.nodes, child)
		return
	}
	if t.obj == nil {
		t.obj = map[string]*trieNode{}
	}
	next := t.obj[key]
	if next == nil {
		next = &trieNode{}
		t.obj[key] = next
	}
	next.nodes = append(next.nodes, child)
}

type expansion struct {
	doc          *document
	visiting     map[*node]bool
	dynamicScope []*resource
	inDynamic    map[*resource]bool
	nodes        int
	limit        int
	walks        int
	walkLimit    int
}

func (e *expansion) over() bool {
	return e.nodes > e.limit || e.walks > e.walkLimit
}

func (d *document) expanded(limit int) int {
	nodes, _ := d.expandedWithWalks(limit)
	return nodes
}

func (d *document) expandedWithWalks(limit int) (int, int) {
	if d.top == nil {
		return 0, 0
	}
	e := expansion{
		doc:       d,
		visiting:  map[*node]bool{d.top: true},
		limit:     limit,
		walkLimit: limit * walksPerNode,
	}
	if d.hasDynamic {
		e.inDynamic = map[*resource]bool{}
	}
	e.walk(d.top)
	if e.over() {
		return limit + 1, e.walks
	}
	return e.nodes, e.walks
}

func (e *expansion) walk(n *node) {
	e.doc.resolve(n, e)
	if e.over() {
		return
	}
	e.nodes += 1 + n.outside
	if e.over() {
		return
	}
	if e.inDynamic != nil && len(n.resource.dynamic) > 0 && !e.inDynamic[n.resource] {
		e.inDynamic[n.resource] = true
		e.dynamicScope = append(e.dynamicScope, n.resource)
		defer func() {
			e.dynamicScope = e.dynamicScope[:len(e.dynamicScope)-1]
			delete(e.inDynamic, n.resource)
		}()
	}
	for _, child := range n.members {
		if e.over() {
			return
		}
		e.walk(child)
	}
	for _, ref := range n.references {
		if e.over() {
			return
		}
		for _, target := range e.targets(ref) {
			if e.over() {
				return
			}
			e.walks++
			if e.over() {
				return
			}
			e.enter(target)
		}
	}
}

func (e *expansion) targets(ref reference) []*node {
	if ref.outermost {
		for _, r := range e.dynamicScope {
			e.walks++
			if e.over() {
				return nil
			}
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
