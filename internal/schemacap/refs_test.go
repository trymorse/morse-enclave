package schemacap

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

type naming struct {
	id string
	// why: a $id on a definition makes that definition the place its own "#" references start from.
	partIDs bool
}

func randomNaming(r *rand.Rand) naming {
	id := [...]string{"", "search.json", "https://example.com/tools/search.json"}[r.IntN(3)]
	return naming{id: id, partIDs: strings.HasPrefix(id, "https://") && r.IntN(2) == 0}
}

func deepRefDAG(r *rand.Rand) []dagNode {
	graph := make([]dagNode, 4+r.IntN(12))
	last := len(graph) - 1
	for i := range last {
		for range 1 + r.IntN(3) {
			graph[i].children = append(graph[i].children, min(last, i+1+r.IntN(3)))
		}
	}
	graph[last].backEdge = r.IntN(4) == 0
	return graph
}

func (n naming) top(r *rand.Rand) string {
	addresses := []string{"urn:morse:arguments"}
	switch {
	case n.partIDs:
		addresses = append(addresses, n.id, "../search.json", "/tools/search.json", "//example.com/tools/search.json")
	case strings.HasPrefix(n.id, "https://"):
		addresses = append(addresses, "", n.id, "search.json", "../tools/search.json")
	default:
		addresses = append(addresses, "", "search.json", "anything", "a/b")
	}
	return addresses[r.IntN(len(addresses))]
}

func (n naming) part(r *rand.Rand, i int) string {
	if n.partIDs && r.IntN(2) == 0 {
		return fmt.Sprintf([...]string{"d%d", "d%d#", "../parts/d%d", "/tools/parts/d%d", "https://example.com/tools/parts/d%d"}[r.IntN(5)], i)
	}
	fragments := []string{"/$defs/d%d", "/%%24defs/d%d", "/$defs/%%64%d"}
	if !n.partIDs {
		fragments = append(fragments, "part-%d")
	}
	return n.top(r) + "#" + fmt.Sprintf(fragments[r.IntN(len(fragments))], i)
}

func (n naming) encode(r *rand.Rand, graph []dagNode) json.RawMessage {
	defs := map[string]any{}
	for i, node := range graph {
		def := map[string]any{"$anchor": fmt.Sprintf("part-%d", i)}
		if n.partIDs {
			def["$id"] = fmt.Sprintf("parts/d%d", i)
		}
		refs := []any{}
		for _, child := range node.children {
			refs = append(refs, map[string]string{"$ref": n.part(r, child)})
		}
		if node.backEdge {
			refs = append(refs, map[string]string{"$ref": n.top(r) + "#"})
		}
		if len(refs) > 0 {
			def["allOf"] = refs
		} else {
			def["type"] = "object"
		}
		defs[fmt.Sprintf("d%d", i)] = def
	}
	schema := map[string]any{"$defs": defs, "$ref": n.id + "#/$defs/d0"}
	if n.id != "" {
		schema["$id"] = n.id
	}
	raw, _ := json.Marshal(schema)
	return raw
}

func compileAlone(raw json.RawMessage) error {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource(Address, doc); err != nil {
		return err
	}
	_, err = compiler.Compile(Address)
	return err
}

// why: the security scan's finding of 2026-12: the cap refused a schema whose references start with "#" and admitted
// the same schema with them spelled through its address or its own $id, both of which the compiler resolves.
func TestSeededReferenceSpellingsShareOneVerdict(t *testing.T) {
	t.Parallel()
	const cases = 500
	refused := 0
	for seed := range uint64(cases) {
		r := rand.New(rand.NewPCG(seed, 9970))
		graph := deepRefDAG(r)
		raw := randomNaming(r).encode(r, graph)
		if err := compileAlone(raw); err != nil {
			t.Fatalf("seed=%d: the compiler cannot resolve %s: %v", seed, raw, err)
		}
		wantOver := expectedExpandedNodes(graph, 0) > Expanded.Most
		over := Check("tools[0].function.parameters", raw)
		if wantOver != (over != nil) || over != nil && over.Limit != Expanded {
			t.Fatalf("seed=%d: got %v, want refused=%v for %s", seed, over, wantOver, raw)
		}
		if wantOver {
			refused++
		}
	}
	if refused < cases/10 || refused > cases*9/10 {
		t.Fatalf("refused %d of %d schemas: the seeds no longer reach both verdicts", refused, cases)
	}
}

func fanout(steps int, def func(i int, next string) string, ref func(i int) string) string {
	defs := make([]string, steps+1)
	for i := range steps {
		next := fmt.Sprintf(`{"$ref":%q}`, ref(i+1))
		defs[i] = fmt.Sprintf(`"d%d":%s`, i, def(i, `"allOf":[`+next+`,`+next+`]`))
	}
	defs[steps] = fmt.Sprintf(`"d%d":%s`, steps, def(steps, `"allOf":[{},{}]`))
	return strings.Join(defs, ",")
}

func TestReferencesThroughIndexesOldAnchorsAndDraftsAreCounted(t *testing.T) {
	t.Parallel()
	inList := func(_ int, body string) string { return `{"anyOf":[{` + body + `}]}` }
	drafts := func(count int) string {
		refs := make([]string, count)
		for i := range refs {
			refs[i] = `{"$ref":"https://json-schema.org/draft/2020-12/schema"}`
		}
		return `{"anyOf":[` + strings.Join(refs, ",") + `]}`
	}
	cases := []struct {
		name, schema string
		over         bool
	}{
		{"index 00", `{"$defs":{` + fanout(12, inList, func(i int) string { return fmt.Sprintf("#/$defs/d%d/anyOf/00", i) }) + `}}`, true},
		{"index +0", `{"$defs":{` + fanout(12, inList, func(i int) string { return fmt.Sprintf("#/$defs/d%d/anyOf/+0", i) }) + `}}`, true},
		{"short index 00", `{"$defs":{` + fanout(3, inList, func(i int) string { return fmt.Sprintf("#/$defs/d%d/anyOf/00", i) }) + `}}`, false},
		{"$id anchor of draft-07", `{"$schema":"http://json-schema.org/draft-07/schema#","definitions":{` +
			fanout(12, func(i int, body string) string { return fmt.Sprintf(`{"$id":"#a%d",%s}`, i, body) }, func(i int) string { return fmt.Sprintf("#a%d", i) }) + `}}`, true},
		{"one published draft", drafts(1), false},
		{"many published drafts", drafts(50), true},
	}
	for _, tc := range cases {
		if err := compileAlone(json.RawMessage(tc.schema)); err != nil {
			t.Fatalf("%s: the compiler cannot resolve it: %v", tc.name, err)
		}
		over := Check("tools[0].function.parameters", json.RawMessage(tc.schema))
		if tc.over != (over != nil) || over != nil && over.Limit != Expanded {
			t.Fatalf("%s: got %v, want refused=%v", tc.name, over, tc.over)
		}
	}
}

type naiveNode struct {
	list     bool
	members  map[string]*naiveNode
	resource *naiveResource
	refs     []written
	compiled []*naiveNode
}

type naiveResource struct {
	top              *naiveNode
	address          string
	anchors, dynamic map[string]*naiveNode
}

type naiveDoc struct {
	top       *naiveNode
	resources map[string][]*naiveNode
}

func buildNaiveDoc(v any, compiled []ResolvedRef) *naiveDoc {
	d := &naiveDoc{resources: map[string][]*naiveNode{}}
	base := &naiveResource{address: Address, anchors: map[string]*naiveNode{}, dynamic: map[string]*naiveNode{}}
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

func (d *naiveDoc) read(v any, home *naiveResource) *naiveNode {
	switch v := v.(type) {
	case map[string]any:
		return d.readObject(v, home)
	case []any:
		n := newNaiveNode(home, len(v))
		n.list = true
		for i, child := range v {
			d.hold(n, strconv.Itoa(i), child)
		}
		return n
	}
	return nil
}

func (d *naiveDoc) readObject(v map[string]any, home *naiveResource) *naiveNode {
	n := newNaiveNode(home, len(v))
	d.name(n, v)
	for key, child := range v {
		if text, ok := child.(string); ok && isRefKey(key) {
			n.refs = append(n.refs, written{key, text})
		}
		d.hold(n, key, child)
	}
	return n
}

func (d *naiveDoc) hold(n *naiveNode, key string, child any) {
	if c := d.read(child, n.resource); c != nil {
		n.members[key] = c
	}
}

func newNaiveNode(home *naiveResource, size int) *naiveNode {
	n := &naiveNode{members: make(map[string]*naiveNode, size), resource: home}
	if home.top == nil {
		home.top = n
	}
	return n
}

func (d *naiveDoc) name(n *naiveNode, object map[string]any) {
	id, _ := object["$id"].(string)
	address, fragment, _ := strings.Cut(id, "#")
	if joined, ok := join(n.resource.address, address); ok && address != "" {
		n.resource = &naiveResource{top: n, address: joined, anchors: map[string]*naiveNode{}, dynamic: map[string]*naiveNode{}}
		d.resources[joined] = append(d.resources[joined], n)
	}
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

func (n *naiveNode) at(pointer string) *naiveNode {
	if pointer == "" {
		return n
	}
	for token := range strings.SplitSeq(pointer[1:], "/") {
		key := strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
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

type naiveRef struct {
	found     []*naiveNode
	outermost bool
	anchor    string
}

func (d *naiveDoc) follow(n *naiveNode, ref written) (naiveRef, int) {
	address, fragment, _ := strings.Cut(ref.text, "#")
	pointer, err := url.PathUnescape(fragment)
	if err != nil {
		return naiveRef{}, 0
	}
	tops, outside := d.named(n, address)
	var r naiveRef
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
	return r, outside
}

func (d *naiveDoc) named(n *naiveNode, address string) ([]*naiveNode, int) {
	if address == "" {
		return []*naiveNode{n.resource.top, d.top}, 0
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

type naiveWalk struct {
	doc      *naiveDoc
	visiting map[*naiveNode]bool
	scope    []*naiveResource
	nodes    int
	limit    int
}

func (d *naiveDoc) expanded(limit int) int {
	w := naiveWalk{doc: d, visiting: map[*naiveNode]bool{d.top: true}, limit: limit}
	w.walk(d.top)
	return min(w.nodes, limit+1)
}

func (w *naiveWalk) walk(n *naiveNode) {
	refs, outside := w.doc.nodeRefs(n)
	w.nodes += 1 + outside
	w.scope = append(w.scope, n.resource)
	defer func() { w.scope = w.scope[:len(w.scope)-1] }()
	for _, child := range n.members {
		if w.nodes > w.limit {
			return
		}
		w.walk(child)
	}
	for _, ref := range refs {
		w.followTargets(naiveTargets(ref, w.scope))
	}
}

func (w *naiveWalk) followTargets(targets []*naiveNode) {
	for _, target := range targets {
		if w.nodes > w.limit {
			return
		}
		if w.visiting[target] {
			continue
		}
		w.visiting[target] = true
		w.walk(target)
		delete(w.visiting, target)
	}
}

func (d *naiveDoc) nodeRefs(n *naiveNode) ([]naiveRef, int) {
	var refs []naiveRef
	outside := 0
	for _, ref := range n.refs {
		r, out := d.follow(n, ref)
		outside += out
		refs = append(refs, r)
	}
	for _, target := range n.compiled {
		if !slices.ContainsFunc(refs, func(r naiveRef) bool { return slices.Contains(r.found, target) }) {
			refs = append(refs, naiveRef{found: []*naiveNode{target}})
		}
	}
	return refs, outside
}

func naiveTargets(ref naiveRef, scope []*naiveResource) []*naiveNode {
	if ref.outermost {
		for _, r := range scope {
			if target := r.dynamic[ref.anchor]; target != nil {
				return []*naiveNode{target}
			}
		}
	}
	return ref.found
}

func decodeSchemaValue(t *testing.T, raw json.RawMessage) any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return v
}

func randomOracleSchema(r *rand.Rand) (json.RawMessage, []ResolvedRef) {
	ids := []string{"", "a", "https://example.com/a", "https://example.com/b", "urn:morse:arguments", "#anc0", "a#anc1"}
	anchors := []string{"", "anc0", "anc1", "/slash"}
	refKeys := []string{"$ref", "$dynamicRef", "$recursiveRef"}
	refTargets := []string{
		"", "#", "#/items/0", "#/items/00", "#/items/+0", "#/items/-1",
		"#/a~1b~0c", "#anc0", "#anc1", "#/slash",
		"a", "a#/k", "a#/items/00", "a#anc0", "a#anc1", "a#/missing",
		"https://example.com/a", "https://example.com/a#/k", "https://example.com/a#anc0",
		"https://example.com/a#/items/00", "https://example.com/a#/00",
		"urn:morse:arguments", "urn:morse:arguments#anc0", "urn:morse:arguments#/items/0",
		"https://json-schema.org/draft/2020-12/schema", "%zz",
	}
	count := 3 + r.IntN(10)
	items := make([]any, count)
	for i := range count {
		items[i] = randomOracleNode(r, ids, anchors, refKeys, refTargets, 2)
	}
	root := map[string]any{"items": items}
	if id := ids[r.IntN(len(ids))]; id != "" {
		root["$id"] = id
	}
	if anc := anchors[r.IntN(len(anchors))]; anc != "" {
		if r.IntN(2) == 0 {
			root["$anchor"] = anc
		} else {
			root["$dynamicAnchor"] = anc
		}
	}
	if r.IntN(4) == 0 {
		root["$recursiveAnchor"] = true
	}
	root["$ref"] = refTargets[r.IntN(len(refTargets))]
	var compiled []ResolvedRef
	if r.IntN(3) == 0 {
		compiled = append(compiled, ResolvedRef{
			HolderPointer: fmt.Sprintf("/items/%d", r.IntN(count)),
			TargetPointer: fmt.Sprintf("/items/%d", r.IntN(count)),
		})
	}
	raw, _ := json.Marshal(root)
	return raw, compiled
}

func randomOracleNode(r *rand.Rand, ids, anchors, refKeys, refTargets []string, depth int) any {
	if depth == 0 || r.IntN(5) == 0 {
		if r.IntN(2) == 0 {
			return []any{map[string]any{"type": "string"}}
		}
		return map[string]any{"type": "object"}
	}
	obj := map[string]any{}
	if id := ids[r.IntN(len(ids))]; id != "" {
		obj["$id"] = id
	}
	if anc := anchors[r.IntN(len(anchors))]; anc != "" {
		switch r.IntN(3) {
		case 0:
			obj["$anchor"] = anc
		case 1:
			obj["$dynamicAnchor"] = anc
		case 2:
			obj["$dynamicAnchor"] = ""
		}
	}
	if r.IntN(5) == 0 {
		obj["$recursiveAnchor"] = true
	}
	for range 1 + r.IntN(2) {
		obj[refKeys[r.IntN(len(refKeys))]] = refTargets[r.IntN(len(refTargets))]
	}
	switch r.IntN(4) {
	case 0:
		obj["k"] = randomOracleNode(r, ids, anchors, refKeys, refTargets, depth-1)
	case 1:
		obj["items"] = []any{randomOracleNode(r, ids, anchors, refKeys, refTargets, depth-1)}
	case 2:
		obj["00"] = map[string]any{"k": map[string]any{}}
	case 3:
		obj["a/b~c"] = map[string]any{}
	}
	return obj
}

func assertOracleCase(t *testing.T, seed uint64, raw json.RawMessage, compiled []ResolvedRef) (refused, trie, anchor bool) {
	t.Helper()
	v := decodeSchemaValue(t, raw)
	doc := newDocument(v, compiled)
	gotNodes, walks := doc.expandedWithWalks(Expanded.Most)
	if walks > Expanded.Most*walksPerNode {
		return false, false, false
	}
	wantNodes := buildNaiveDoc(v, compiled).expanded(Expanded.Most)
	gotOver := CheckResolved("tools[0].function.parameters", raw, compiled)
	wantRefused := wantNodes > Expanded.Most
	if (gotOver != nil) != wantRefused || (gotNodes > Expanded.Most) != wantRefused {
		t.Fatalf("seed=%d: indexed=%d (over=%v), naive=%d for %s", seed, gotNodes, gotOver, wantNodes, raw)
	}
	if gotOver != nil {
		wantMsg := (&Over{"tools[0].function.parameters", Expanded, Expanded.Most + 1}).Error()
		if gotOver.Error() != wantMsg {
			t.Fatalf("seed=%d: got %q, want %q", seed, gotOver.Error(), wantMsg)
		}
	}
	return wantRefused, len(doc.tries) > 0, doc.anchorIndex != nil
}

// why: indexed lookup (trie, anchor index, join cache and dynamic scope dedup) must match direct naive walking of
// every matching $id resource on every schema under the target-walk cap.
func TestSeededIndexedCheckMatchesDirectOracle(t *testing.T) {
	t.Parallel()
	const cases = 1000
	refused, usedTrie, usedAnchorIndex := 0, 0, 0
	for seed := range uint64(cases) {
		r := rand.New(rand.NewPCG(seed, 10066))
		raw, compiled := randomOracleSchema(r)
		over, trie, anchor := assertOracleCase(t, seed, raw, compiled)
		if over {
			refused++
		}
		if trie {
			usedTrie++
		}
		if anchor {
			usedAnchorIndex++
		}
	}
	if refused < cases/10 || refused > cases*9/10 {
		t.Fatalf("refused %d of %d schemas: the seeds no longer reach both verdicts", refused, cases)
	}
	if usedTrie == 0 || usedAnchorIndex == 0 {
		t.Fatalf("indexed paths under-exercised: trie=%d anchorIndex=%d", usedTrie, usedAnchorIndex)
	}
}

func repeatedIDMissingRefSchema(n int, address, fragment string) json.RawMessage {
	items := make([]string, n)
	for i := range n {
		items[i] = fmt.Sprintf(`{"$id":%q,"$ref":%q}`, address, address+"#"+fragment)
	}
	return json.RawMessage(`{"anyOf":[` + strings.Join(items, ",") + `]}`)
}

func repeatedIDSelfRefSchema(n int, address string) json.RawMessage {
	items := make([]string, n)
	for i := range n {
		items[i] = fmt.Sprintf(`{"$id":%q,"$ref":%q}`, address, address)
	}
	return json.RawMessage(`{"anyOf":[` + strings.Join(items, ",") + `]}`)
}

func distinctMissingFragmentsSchema(ids, refs int, address string) json.RawMessage {
	items := make([]string, 0, ids+refs)
	for range ids {
		items = append(items, fmt.Sprintf(`{"$id":%q}`, address))
	}
	for i := range refs {
		items = append(items, fmt.Sprintf(`{"$ref":"%s#/x%d"}`, address, i))
	}
	return json.RawMessage(`{"anyOf":[` + strings.Join(items, ",") + `]}`)
}

func deepRepeatedTreesSchema(trees, depth, refs int, address string) json.RawMessage {
	inner := strings.Repeat(`{"k":`, depth-1) + `{}` + strings.Repeat(`}`, depth-1)
	tree := fmt.Sprintf(`{"$id":%q,"k":%s}`, address, inner)
	items := make([]string, 0, trees+refs)
	for range trees {
		items = append(items, tree)
	}
	prefix := address + "#" + strings.Repeat("/k", depth) + "/m"
	for i := range refs {
		items = append(items, fmt.Sprintf(`{"$ref":"%s%d"}`, prefix, i))
	}
	return json.RawMessage(`{"anyOf":[` + strings.Join(items, ",") + `]}`)
}

func nestedRepeatedArraySchema(depth, width int, address string) json.RawMessage {
	leaves := make([]string, width)
	for i := range width {
		leaves[i] = "{}"
	}
	inner := `{"a":[` + strings.Join(leaves, ",") + `]}`
	for range depth {
		inner = fmt.Sprintf(`{"$id":%q,"k":%s}`, address, inner)
	}
	refs := make([]string, depth)
	for i := range depth {
		refs[i] = fmt.Sprintf(`{"$ref":"%s#%s/a/0/miss"}`, address, strings.Repeat("/k", i))
	}
	return json.RawMessage(`{"$defs":{"root":` + inner + `},"anyOf":[` + strings.Join(refs, ",") + `]}`)
}

func visitingCycleSchema(chain, refs int, address string) json.RawMessage {
	defs := make([]string, chain)
	for i := range chain - 1 {
		defs[i] = fmt.Sprintf(`"n%d":{"$id":%q,"$ref":"#/$defs/n%d"}`, i, address, i+1)
	}
	list := make([]string, refs)
	for i := range refs {
		list[i] = fmt.Sprintf(`{"$ref":%q}`, address)
	}
	defs[chain-1] = fmt.Sprintf(`"n%d":{"$id":%q,"anyOf":[%s]}`, chain-1, address, strings.Join(list, ","))
	return json.RawMessage(`{"$defs":{` + strings.Join(defs, ",") + `},"$ref":"#/$defs/n0"}`)
}

func dynamicScopeChainSchema(chain int) json.RawMessage {
	defs := make([]string, chain)
	for i := range chain - 1 {
		defs[i] = fmt.Sprintf(`"n%d":{"$id":"https://x/r%d","$dynamicAnchor":"a%d","$dynamicRef":"#a%d","$ref":"https://x/r%d"}`, i, i, i, i, i+1)
	}
	defs[chain-1] = fmt.Sprintf(`"n%d":{"$id":"https://x/r%d","$dynamicAnchor":"a%d","$dynamicRef":"#a%d"}`, chain-1, chain-1, chain-1, chain-1)
	return json.RawMessage(`{"$id":"https://x/root","$defs":{` + strings.Join(defs, ",") + `},"$ref":"https://x/r0"}`)
}

func repeatedIDAnchorsSchema(ids, refs int, address string) json.RawMessage {
	items := make([]string, 0, ids+refs)
	for i := range ids {
		items = append(items, fmt.Sprintf(`{"$id":%q,"$anchor":"a%d"}`, address, i%7))
	}
	for i := range refs {
		items = append(items, fmt.Sprintf(`{"$ref":"%s#m%d"}`, address, i))
	}
	return json.RawMessage(`{"anyOf":[` + strings.Join(items, ",") + `]}`)
}

func randomHostileSchema(r *rand.Rand) json.RawMessage {
	addr := [...]string{"a", "https://example.com/a", "urn:morse:arguments"}[r.IntN(3)]
	switch r.IntN(8) {
	case 0:
		return repeatedIDMissingRefSchema(50+r.IntN(1900), addr, "/x")
	case 1:
		return repeatedIDSelfRefSchema(50+r.IntN(1900), addr)
	case 2:
		return distinctMissingFragmentsSchema(100+r.IntN(900), 100+r.IntN(850), addr)
	case 3:
		return deepRepeatedTreesSchema(10+r.IntN(50), 5+r.IntN(22), 20+r.IntN(200), addr)
	case 4:
		return nestedRepeatedArraySchema(5+r.IntN(20), 200+r.IntN(1200), addr)
	case 5:
		return visitingCycleSchema(10+r.IntN(200), 20+r.IntN(400), addr)
	case 6:
		return dynamicScopeChainSchema(20 + r.IntN(500))
	default:
		return repeatedIDAnchorsSchema(100+r.IntN(800), 100+r.IntN(800), addr)
	}
}

func assertHostileCase(t *testing.T, seed uint64, raw json.RawMessage) (hitCap, refused bool) {
	t.Helper()
	if len(raw) > Bytes.Most {
		return false, false
	}
	v := decodeSchemaValue(t, raw)
	var s shape
	s.walk(v, 1)
	if s.depth > Depth.Most || s.nodes > Nodes.Most || s.pattern > Pattern.Most || !s.refers {
		return false, false
	}
	walkCap := Expanded.Most * walksPerNode
	nodes, walks := newDocument(v, nil).expandedWithWalks(Expanded.Most)
	if walks > walkCap+1 {
		t.Fatalf("seed=%d: walked %d targets, cap is %d", seed, walks, walkCap+1)
	}
	if walks > walkCap && nodes <= Expanded.Most {
		t.Fatalf("seed=%d: hit walk cap (%d) but returned nodes=%d <= %d", seed, walks, nodes, Expanded.Most)
	}
	over := Check("tools[0].function.parameters", raw)
	if (nodes > Expanded.Most) != (over != nil) {
		t.Fatalf("seed=%d: expanded=%d, Check=%v", seed, nodes, over)
	}
	return walks > walkCap, over != nil
}

// why: no schema within the byte, depth, node and pattern caps can make the size check walk more than
// walksPerNode*Expanded.Most+1 reference targets, and hitting that cap refuses closed.
func TestSeededHostileSchemasStayWithinTargetWalkCap(t *testing.T) {
	t.Parallel()
	const cases = 300
	hitWalkCap, refused := 0, 0
	for seed := range uint64(cases) {
		r := rand.New(rand.NewPCG(seed, 20066))
		hit, over := assertHostileCase(t, seed, randomHostileSchema(r))
		if hit {
			hitWalkCap++
		}
		if over {
			refused++
		}
	}
	if hitWalkCap == 0 || refused == 0 {
		t.Fatalf("hostile generator missed walk cap or refusals: hitWalkCap=%d refused=%d", hitWalkCap, refused)
	}
}

// why: pins repeated-$id attack shapes and verifies that decoy repeated $ids in examples cannot hide a doubling bomb.
func TestRepeatedIDAttackShapesStayBoundedAndPreserveVerdicts(t *testing.T) {
	t.Parallel()
	walkCap := Expanded.Most * walksPerNode
	decoyBomb := func() json.RawMessage {
		decoys := make([]string, 200)
		for i := range decoys {
			decoys[i] = `{"$id":"https://example.com/bomb"}`
		}
		defs := fanout(12, func(_ int, body string) string { return `{` + body + `}` }, func(i int) string {
			return fmt.Sprintf("https://example.com/bomb#/$defs/d%d", i)
		})
		return json.RawMessage(`{"examples":[` + strings.Join(decoys, ",") + `],"$defs":{"real":{"$id":"https://example.com/bomb","$defs":{` + defs + `}}},"$ref":"https://example.com/bomb#/$defs/d0"}`)
	}()
	overwrittenRecursiveBomb := func() json.RawMessage {
		defs := fanout(6, func(_ int, body string) string { return `{` + body + `}` }, func(i int) string {
			return fmt.Sprintf("https://example.com/b#/$defs/d%d", i)
		})
		return json.RawMessage(`{"$id":"https://example.com/a","$recursiveAnchor":true,"items":[{"$dynamicAnchor":""},{"$id":"https://example.com/a","$ref":"https://example.com/b#/$defs/d0"},{"$id":"https://example.com/b","$defs":{` + defs + `}},{"$recursiveRef":"https://example.com/a"},{"$recursiveRef":"https://example.com/a"}]}`)
	}()
	cases := []struct {
		name    string
		raw     json.RawMessage
		refused bool
		maxWalk int
	}{
		{"1990 repeated $id with missing ref", repeatedIDMissingRefSchema(1990, "a", "/x"), false, 10},
		{"1990 repeated $id with self ref", repeatedIDSelfRefSchema(1990, "a"), true, walkCap + 1},
		{"1000 repeated $id with 990 distinct missing refs", distinctMissingFragmentsSchema(1000, 990, "https://x/a"), false, 1000},
		{"60 deep repeated trees with 180 deep missing refs", deepRepeatedTreesSchema(60, 28, 180, "https://x/a"), false, walkCap},
		{"nested repeated $id array expansion hits walk cap", nestedRepeatedArraySchema(25, 1000, "https://x/a"), true, walkCap + 1},
		{"decoy repeated $id in examples beside real doubling bomb", decoyBomb, true, walkCap + 1},
		{"overwritten $recursiveAnchor still follows repeated $id target", overwrittenRecursiveBomb, true, walkCap + 1},
		{"valid schema with repeated $id inside examples", json.RawMessage(`{"type":"object","examples":[{"$id":"a"},{"$id":"a"}],"$defs":{"x":{"type":"string"}},"$ref":"#/$defs/x"}`), false, 10},
	}
	for _, tc := range cases {
		over := Check("tools[0].function.parameters", tc.raw)
		if (over != nil) != tc.refused {
			t.Fatalf("%s: got %v, want refused=%v", tc.name, over, tc.refused)
		}
		if over != nil && over.Limit != Expanded {
			t.Fatalf("%s: refused for %s, want %s", tc.name, over.Limit.Name, Expanded.Name)
		}
		_, walks := newDocument(decodeSchemaValue(t, tc.raw), nil).expandedWithWalks(Expanded.Most)
		if walks > tc.maxWalk {
			t.Fatalf("%s: walked %d targets, want <= %d", tc.name, walks, tc.maxWalk)
		}
	}
}
