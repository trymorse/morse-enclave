package schemacap

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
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
