package schemacap

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

func doublingChainSchema(steps int) json.RawMessage {
	defs := make([]string, steps+1)
	for i := range steps {
		defs[i] = fmt.Sprintf(`"d%d":{"allOf":[{"$ref":"#/$defs/d%d"},{"$ref":"#/$defs/d%d"}]}`, i, i+1, i+1)
	}
	defs[steps] = fmt.Sprintf(`"d%d":{"type":"object"}`, steps)
	return json.RawMessage(`{"type":"object","$defs":{` + strings.Join(defs, ",") + `},"$ref":"#/$defs/d0"}`)
}

func TestDoublingRefChainRefused(t *testing.T) {
	t.Parallel()
	for _, steps := range []int{10, 20, 60, 390} {
		schema := doublingChainSchema(steps)
		over := Check("tools[0].function.parameters", schema)
		if over == nil {
			t.Fatalf("steps=%d (%d bytes): accepted doubling $ref chain, want refusal", steps, len(schema))
		}
		if over.Limit != Expanded {
			t.Fatalf("steps=%d: refused for %s, want %s", steps, over.Limit.Name, Expanded.Name)
		}
		if over.Found <= Expanded.Most {
			t.Fatalf("steps=%d: found=%d, want > %d", steps, over.Found, Expanded.Most)
		}
	}
}

func TestSmallAndRecursiveRefSchemasAccepted(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		schema string
	}{
		{"small doubling chain", string(doublingChainSchema(4))},
		{"root self ref", `{"type":"array","items":{"$ref":"#"}}`},
		{"recursive linked list", `{"type":"object","$defs":{"node":{"type":"object","properties":{"next":{"$ref":"#/$defs/node"}}}},"$ref":"#/$defs/node"}`},
		{"mutual recursion", `{"$defs":{"a":{"type":"object","properties":{"b":{"$ref":"#/$defs/b"}}},"b":{"type":"object","properties":{"a":{"$ref":"#/$defs/a"}}}},"$ref":"#/$defs/a"}`},
	}
	for _, tc := range cases {
		if over := Check("response_format.json_schema.schema", json.RawMessage(tc.schema)); over != nil {
			t.Fatalf("%s: unexpectedly refused: %v", tc.name, over)
		}
	}
}

func TestAnchorDynamicAndEscapedPointerFanoutRefused(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		schema string
	}{
		{
			name: "$anchor with $ref",
			schema: func() string {
				defs := make([]string, 13)
				for i := range 12 {
					defs[i] = fmt.Sprintf(`"d%d":{"$anchor":"a%d","allOf":[{"$ref":"#a%d"},{"$ref":"#a%d"}]}`, i, i, i+1, i+1)
				}
				defs[12] = `"d12":{"$anchor":"a12","type":"object"}`
				return `{"$defs":{` + strings.Join(defs, ",") + `},"$ref":"#a0"}`
			}(),
		},
		{
			name: "$dynamicAnchor with $dynamicRef",
			schema: func() string {
				defs := make([]string, 13)
				for i := range 12 {
					defs[i] = fmt.Sprintf(`"d%d":{"$dynamicAnchor":"a%d","allOf":[{"$dynamicRef":"#a%d"},{"$dynamicRef":"#a%d"}]}`, i, i, i+1, i+1)
				}
				defs[12] = `"d12":{"$dynamicAnchor":"a12","type":"object"}`
				return `{"$defs":{` + strings.Join(defs, ",") + `},"$dynamicRef":"#a0"}`
			}(),
		},
		{
			name: "escaped JSON pointer (~1, ~0, %20)",
			schema: func() string {
				defs := make([]string, 13)
				for i := range 12 {
					defs[i] = fmt.Sprintf(`"a/b~%d c":{"allOf":[{"$ref":"#/$defs/a~1b~0%d%%20c"},{"$ref":"#/$defs/a~1b~0%d%%20c"}]}`, i, i+1, i+1)
				}
				defs[12] = `"a/b~12 c":{"type":"object"}`
				return `{"$defs":{` + strings.Join(defs, ",") + `},"$ref":"#/$defs/a~1b~00%20c"}`
			}(),
		},
	}
	for _, tc := range cases {
		over := Check("response_format.json_schema.schema", json.RawMessage(tc.schema))
		if over == nil || over.Limit != Expanded {
			t.Fatalf("%s: got %v, want refusal for %s", tc.name, over, Expanded.Name)
		}
	}
}

type dagNode struct {
	children []int
	backEdge bool
}

func visitDAGNode(nodes []dagNode, idx int, active []bool, capStop int) int {
	n := nodes[idx]
	if len(n.children) == 0 && !n.backEdge {
		return 1
	}
	count := 2
	for _, child := range n.children {
		count++
		if !active[child] {
			active[child] = true
			count += visitDAGNode(nodes, child, active, capStop)
			active[child] = false
		}
		if count > capStop {
			return capStop
		}
	}
	if n.backEdge {
		count++
	}
	return count
}

func expectedExpandedNodes(nodes []dagNode, rootIdx int) int {
	const capStop = 2001
	total := 2
	active := make([]bool, len(nodes))
	for i := range nodes {
		total += visitDAGNode(nodes, i, active, capStop)
		if total > capStop {
			return capStop
		}
	}
	active[rootIdx] = true
	total += visitDAGNode(nodes, rootIdx, active, capStop)
	return min(total, capStop)
}

func randomRefDAG(r *rand.Rand) []dagNode {
	n := 2 + r.IntN(14)
	graph := make([]dagNode, n)
	for i := 0; i < n-1; i++ {
		fanout := 1 + r.IntN(3)
		for range fanout {
			target := i + 1 + r.IntN(n-1-i)
			graph[i].children = append(graph[i].children, target)
		}
	}
	if r.IntN(4) == 0 {
		graph[n-1].backEdge = true
	}
	return graph
}

func encodeRefDAG(graph []dagNode) json.RawMessage {
	defs := make([]string, len(graph))
	for i, node := range graph {
		if len(node.children) == 0 && !node.backEdge {
			defs[i] = fmt.Sprintf(`"d%d":{"type":"object"}`, i)
			continue
		}
		refs := make([]string, 0, len(node.children)+1)
		for _, child := range node.children {
			refs = append(refs, fmt.Sprintf(`{"$ref":"#/$defs/d%d"}`, child))
		}
		if node.backEdge {
			refs = append(refs, `{"$ref":"#"}`)
		}
		defs[i] = fmt.Sprintf(`"d%d":{"allOf":[%s]}`, i, strings.Join(refs, ","))
	}
	return json.RawMessage(`{"$defs":{` + strings.Join(defs, ",") + `},"$ref":"#/$defs/d0"}`)
}

func TestSeededRefExpansionRespectsCap(t *testing.T) {
	t.Parallel()
	const cases = 500
	for seed := range uint64(cases) {
		r := rand.New(rand.NewPCG(seed, 9130))
		graph := randomRefDAG(r)
		raw := encodeRefDAG(graph)
		wantOver := expectedExpandedNodes(graph, 0) > Expanded.Most
		over := Check("response_format.json_schema.schema", raw)
		if wantOver && (over == nil || over.Limit != Expanded) {
			t.Fatalf("seed=%d n=%d: got %v, want refusal for %s", seed, len(graph), over, Expanded.Name)
		}
		if !wantOver && over != nil {
			t.Fatalf("seed=%d n=%d: unexpectedly refused: %v", seed, len(graph), over)
		}
	}
}
