package toolschema

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	schemasTried = 1500
	argsPerTry   = 40
)

type writer struct {
	r *rand.Rand
	// why: draft 4 writes an exclusive bound as a flag beside the bound, and later drafts as a number of its own.
	draft4 bool
	// why: only a schema that names its draft has a settled meaning for dependencies and for words beside a $ref.
	declared bool
}

func (w writer) one(of ...any) any { return of[w.r.IntN(len(of))] }

func (w writer) odds(in int) bool { return w.r.IntN(in) == 0 }

func (w writer) node(depth int) map[string]any {
	kinds := 5
	if depth == 0 {
		kinds = 2
	}
	if w.declared && w.odds(12) {
		return w.reference()
	}
	switch w.r.IntN(kinds) {
	case 0:
		return map[string]any{"type": w.one("string", []any{"string", "null"})}
	case 1:
		return w.number()
	case 2:
		return w.tuple(depth - 1)
	case 3:
		return map[string]any{"anyOf": []any{w.node(depth - 1), w.node(depth - 1)}}
	default:
		return w.object(depth - 1)
	}
}

func (w writer) reference() map[string]any {
	node := map[string]any{"$ref": "#/definitions/d", "description": "d"}
	if w.odds(4) {
		node["type"] = "string"
	}
	return node
}

func (w writer) number() map[string]any {
	node := map[string]any{"type": w.one("integer", "integer", "number", []any{"integer", "string"}, []any{"integer", "number"})}
	for _, words := range [][2]string{{"minimum", "exclusiveMinimum"}, {"maximum", "exclusiveMaximum"}} {
		inclusive, exclusive := words[0], words[1]
		if !w.odds(3) {
			node[inclusive] = w.one(-2.5, -2, -1.5, -0.5, 0, 0.5, 1, 1.5, 2, 2.5)
		}
		switch {
		case !w.draft4 && w.odds(2):
			node[exclusive] = w.one(-2.5, -1, -0.5, 0, 0.5, 1, 2.5)
		case w.draft4 && node[inclusive] != nil && w.odds(2):
			node[exclusive] = w.odds(2)
		}
	}
	return node
}

func (w writer) tuple(depth int) map[string]any {
	places := make([]any, 1+w.r.IntN(3))
	for i := range places {
		places[i] = w.node(depth)
	}
	node := map[string]any{"type": "array", "items": places}
	if rest := w.one(nil, true, false, w.node(depth)); rest != nil {
		node["additionalItems"] = rest
	}
	if w.odds(3) {
		node["minItems"] = w.r.IntN(4)
	}
	if w.odds(3) {
		node["maxItems"] = w.r.IntN(4)
	}
	return node
}

var names = []string{"a", "items", "minimum", "properties"}

func (w writer) object(depth int) map[string]any {
	properties := map[string]any{}
	for _, name := range names {
		if w.odds(3) {
			properties[name] = w.node(depth)
		}
	}
	node := map[string]any{"properties": properties}
	if !w.odds(4) {
		node["type"] = "object"
	}
	if rest := w.one(nil, nil, nil, true, false, w.node(depth)); rest != nil {
		node["additionalProperties"] = rest
	}
	if w.odds(2) {
		node["minProperties"] = w.r.IntN(5)
	}
	if w.odds(3) {
		node["required"] = []any{w.one("a", "items")}
	}
	if w.declared && w.odds(8) {
		node["dependencies"] = map[string]any{"a": w.one([]any{"items"}, w.node(depth))}
	}
	return node
}

func (w writer) argument(depth int) any {
	kinds := 6
	if depth == 0 {
		kinds = 4
	}
	switch w.r.IntN(kinds) {
	case 0:
		return "x"
	case 1:
		return nil
	case 2:
		return w.r.IntN(7) - 3
	case 3:
		return float64(w.r.IntN(6)) - 2.5
	case 4:
		list := make([]any, w.r.IntN(5))
		for i := range list {
			list[i] = w.argument(depth - 1)
		}
		return list
	default:
		object := map[string]any{}
		for _, name := range append([]string{"extra"}, names...) {
			if w.odds(2) {
				object[name] = w.argument(depth - 1)
			}
		}
		return object
	}
}

func (w writer) nullUnset(node any) {
	schema, ok := node.(map[string]any)
	if !ok {
		return
	}
	for _, name := range names {
		properties, _ := schema["properties"].(map[string]any)
		w.nullUnset(properties[name])
	}
	for _, key := range []string{"items", "anyOf"} {
		list, _ := schema[key].([]any)
		for _, child := range list {
			w.nullUnset(child)
		}
	}
	w.nullUnset(schema["additionalItems"])
	w.nullUnset(schema["additionalProperties"])
	if properties, ok := schema["properties"].(map[string]any); ok && len(properties) == 0 && w.odds(2) {
		schema["properties"] = []any{}
	}
	for _, key := range []string{"minimum", "exclusiveMaximum", "enum", "required", "minItems", "additionalProperties", "format", "properties", "anyOf"} {
		if _, has := schema[key]; !has && w.odds(6) {
			schema[key] = nil
		}
	}
}

func encoded(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func compiled(t *testing.T, draft *jsonschema.Draft, raw []byte) *jsonschema.Schema {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(draft)
	if err := c.AddResource("urn:arguments", doc); err != nil {
		t.Fatalf("%v in %s", err, raw)
	}
	schema, err := c.Compile("urn:arguments")
	if err != nil {
		t.Fatalf("%v in %s", err, raw)
	}
	return schema
}

func toolWith(parameters []byte) json.RawMessage {
	return fmt.Appendf(nil, `[{"type":"function","function":{"name":"act","parameters":%s}}]`, parameters)
}

func parametersOf(t *testing.T, tools json.RawMessage) json.RawMessage {
	t.Helper()
	var list []struct {
		Function struct{ Parameters json.RawMessage }
	}
	if err := json.Unmarshal(tools, &list); err != nil || len(list) != 1 {
		t.Fatalf("one tool wanted: %v in %s", err, tools)
	}
	return list[0].Function.Parameters
}

// why: Relace refused these spellings, so the rewritten tool must reach it in the current spelling and still allow the
// arguments the client's own schema allows, no more and no fewer. Compiling a result that names no draft as 2020-12 fails
// on any array items, exclusive flag, null keyword or [] property map left in it.
func TestRespelledSchemaAllowsTheSameArguments(t *testing.T) {
	r := rand.New(rand.NewPCG(8697, 1214))
	verdicts := map[bool]int{}
	for try := range schemasTried {
		w := writer{r: r, draft4: try%2 == 0, declared: try%4 > 1}
		draft, name := jsonschema.Draft7, "http://json-schema.org/draft-07/schema#"
		if w.draft4 {
			draft, name = jsonschema.Draft4, "http://json-schema.org/draft-04/schema#"
		}
		root := map[string]any{"type": "object", "properties": map[string]any{"a": w.node(3)}, "definitions": map[string]any{"d": w.number()}}
		if w.declared {
			root["$schema"] = name
		}
		original := compiled(t, draft, encoded(t, root))
		w.nullUnset(root)
		sent := encoded(t, root)
		tools, _ := Respell(toolWith(sent))
		got := parametersOf(t, tools)
		respelled := compiled(t, jsonschema.Draft2020, got)
		for range argsPerTry {
			raw := encoded(t, map[string]any{"a": w.argument(3)})
			args, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			want := original.Validate(args) == nil
			if allows := respelled.Validate(args) == nil; allows != want {
				t.Fatalf("try %d: arguments %s allowed %t, want %t\nsent %s\ngot  %s", try, raw, allows, want, sent, got)
			}
			verdicts[want]++
		}
	}
	if min(verdicts[true], verdicts[false]) < schemasTried {
		t.Fatalf("arguments allowed and refused %v: too few of one to tell the schemas apart", verdicts)
	}
}

// why: Relace answered these kinds of spelling with "Invalid request" on 2026-12-26, and took every one wanted here.
func TestRespellWritesTheSpellingRelaceTakes(t *testing.T) {
	for name, c := range map[string]struct{ sent, want string }{
		"tuple":                       {`{"items":[{"type":"string"}],"additionalItems":false}`, `{"prefixItems":[{"type":"string"}],"items":false}`},
		"empty tuple":                 {`{"type":"array","items":[]}`, `{"type":"array"}`},
		"exclusive flag":              {`{"type":"number","minimum":0,"exclusiveMinimum":true}`, `{"type":"number","exclusiveMinimum":0}`},
		"inclusive flag":              {`{"type":"number","maximum":9,"exclusiveMaximum":false}`, `{"type":"number","maximum":9}`},
		"fractional integer bounds":   {`{"type":"integer","minimum":-0.5,"maximum":2.5}`, `{"type":"integer","minimum":0,"maximum":2}`},
		"fractional exclusive bounds": {`{"type":"integer","exclusiveMinimum":0.5,"exclusiveMaximum":2.5}`, `{"type":"integer","exclusiveMinimum":0,"exclusiveMaximum":3}`},
		"too few named properties":    {`{"type":"object","minProperties":1}`, `{"type":"object","minProperties":1,"additionalProperties":true}`},
		"null keywords":               {`{"type":"string","enum":null,"format":null}`, `{"type":"string"}`},
		"null property":               {`{"properties":{"path":null}}`, `{"properties":{"path":{}}}`},
		"empty property list":         {`{"type":"object","properties":[]}`, `{"type":"object","properties":{}}`},
		"loose dash":                  {`{"pattern":"^[\\w-.]+-[\\d-_]$"}`, `{"pattern":"^[\\w\\-.]+-[\\d\\-_]$"}`},
		"dash after a dash":           {`{"pattern":"^[\\w--a]$"}`, `{"pattern":"^[\\w\\-\\-a]$"}`},
		"no range after a loose dash": {`{"pattern":"^[\\w-a-z0-9]$"}`, `{"pattern":"^[\\w\\-a\\-z0-9]$"}`},
		"range from a dash":           {`{"pattern":"^[^\\d-\\x41--z]$"}`, `{"pattern":"^[^\\d\\-\\x41\\--z]$"}`},
		"dash before a class":         {`{"pattern":"^[.-\\w]$"}`, `{"pattern":"^[.\\-\\w]$"}`},
		"property escape with dash":   {`{"pattern":"^[\\w-\\p{L}-z\\w-\\P{N}-z]$"}`, `{"pattern":"^[\\w\\-\\p{L}\\-z\\w\\-\\P{N}\\-z]$"}`},
		"unicode and control escapes": {`{"pattern":"^[\\w-\\u0041-z\\w-\\cA-z]$"}`, `{"pattern":"^[\\w\\-\\u0041\\-z\\w\\-\\cA\\-z]$"}`},
		"unended property escape":     {`{"pattern":"^[\\p{-\\w]$"}`, `{"pattern":"^[\\p{\\-\\w]$"}`},
		"multibyte rune with dash":    {`{"pattern":"^[\\w-é-z]$"}`, `{"pattern":"^[\\w\\-é\\-z]$"}`},
		"older draft named":           {`{"$schema":"http://json-schema.org/draft-07/schema#","properties":{"dependencies":{"type":"array","items":[{}]}}}`, `{"properties":{"dependencies":{"type":"array","prefixItems":[{}]}}}`},
		"inside a definition":         {`{"$defs":{"d":{"items":[{}]}}}`, `{"$defs":{"d":{"prefixItems":[{}]}}}`},
		"null default is a value":     {`{"default":null,"minimum":null}`, `{"default":null}`},
		"order of the names":          {`{"properties":{"path":{"type":"string"},"content":{"enum":null}},"required":["path"],"additionalProperties":false}`, `{"properties":{"path":{"type":"string"},"content":{}},"required":["path"],"additionalProperties":false}`},
		"values are not schemas":      {`{"enum":[{"items":[]}],"minimum":null}`, `{"enum":[{"items":[]}]}`},
	} {
		tools, changed := Respell(toolWith([]byte(c.sent)))
		if got := string(parametersOf(t, tools)); got != c.want || !changed {
			t.Errorf("%s: %s became %s (changed %t), want %s", name, c.sent, got, changed, c.want)
		}
	}
}

// why: a tool that needs no change keeps its bytes, so the vendor's prompt cache still matches it.
func TestRespellKeepsTheBytesOfWhatItDoesNotChange(t *testing.T) {
	const plain = `{"type":"function","function":{"name":"read","parameters":{"type":"object","properties":{"path":{"type":"string","pattern":"^[\\w.-]+\\-[a-z]$"},"n":{"type":"integer","minimum":1.0}},"required":["path"]}}}`
	for _, tools := range []string{
		`[` + plain + `]`,
		` [ {"type":"function","function":{"name":"now"}} ] `,
		`[{"type":"function","function":{"name":"pick","parameters":{"$defs":{"d":{"items":[{"type":"string"}]}},"$ref":"#/$defs/d/items/0"}}}]`,
		`[{"type":"function","function":{"name":"pick","parameters":{"type":"object","minProperties":1,"unevaluatedProperties":false}}}]`,
		`[{"type":"function","function":{"name":"pick","parameters":{"type":"integer","minimum":5,"maximum":1}}}]`,
		`[{"type":"function","function":{"name":"pick","parameters":{"$schema":"http://json-schema.org/draft-07/schema#","dependencies":{"a":["b"]},"properties":{"a":{"items":[{}]}}}}}]`,
		`[{"type":"function","function":{"name":"pick","parameters":{"$schema":"http://json-schema.org/draft-04/schema#","id":"urn:a","type":"integer","minimum":0.5,"exclusiveMinimum":true}}}]`,
		`[{"type":"function","function":{"name":"pick","parameters":{"$schema":"http://json-schema.org/draft-07/schema#","type":"string"}}}]`,
		`[{"type":"function","function":{"name":"pick","parameters":{"pattern":"^[\\p{L-\\w}]$"}}}]`,
		`{"not":"a list"}`,
		`null`,
	} {
		if got, changed := Respell(json.RawMessage(tools)); string(got) != tools || changed {
			t.Errorf("%s became %s (changed %t)", tools, got, changed)
		}
	}
	const other = `{"type":"function","function":{"name":"b","description":"<b> & c","parameters":`
	mixed, _ := Respell(json.RawMessage(`[` + plain + `,` + other + `{"items":[]}}}]`))
	if want := `[` + plain + `,` + other + `{}}}]`; string(mixed) != want {
		t.Errorf("a plain tool beside a rewritten one became %s, want %s", mixed, want)
	}
}

// why: stated intent — rewriting tool schemas for Relace must stay linear so one request with repeated unended \p{
// escapes or tens of thousands of null keywords cannot hold a processor core.
func TestRespellEndsQuicklyOnUnfinishedPatternsAndNullWords(t *testing.T) {
	const limit = 3 * time.Second

	unended := strings.Repeat(`\p{`, 15_000)
	unendedUpper := strings.Repeat(`\P{`, 15_000)
	closedThenUnended := `[\p{L}-\w][` + unended
	wantClosedThenUnended := `[\p{L}\-\w][` + unended

	var nullObject strings.Builder
	nullObject.WriteString(`{"type":"string","default":null`)
	for i := range 80_000 {
		nullObject.WriteString(`,"k`)
		nullObject.WriteString(strconv.Itoa(i))
		nullObject.WriteString(`":null`)
	}
	nullObject.WriteString(`,"const":null}`)

	patternParams := func(pattern string) []byte {
		return fmt.Appendf(nil, `{"type":"string","pattern":%s}`, encoded(t, pattern))
	}

	cases := []struct {
		name        string
		sent        []byte
		want        []byte
		wantChanged bool
	}{
		{
			name:        "unended \\p{ inside brackets",
			sent:        patternParams("[" + unended),
			want:        patternParams("[" + unended),
			wantChanged: false,
		},
		{
			name:        "unended \\P{ outside brackets",
			sent:        patternParams(unendedUpper),
			want:        patternParams(unendedUpper),
			wantChanged: false,
		},
		{
			name:        "unended \\p{ after a closed property",
			sent:        patternParams(closedThenUnended),
			want:        patternParams(wantClosedThenUnended),
			wantChanged: true,
		},
		{
			name:        "80,000 null keywords",
			sent:        []byte(nullObject.String()),
			want:        []byte(`{"type":"string","default":null,"const":null}`),
			wantChanged: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tools := toolWith(tc.sent)
			start := time.Now()
			got, changed := Respell(tools)
			took := time.Since(start)
			if changed != tc.wantChanged {
				t.Fatalf("changed = %t, want %t", changed, tc.wantChanged)
			}
			if gotParams := parametersOf(t, got); !bytes.Equal(gotParams, tc.want) {
				t.Fatalf("rewritten parameters length %d, want %d", len(gotParams), len(tc.want))
			}
			if took > limit {
				t.Errorf("Respell took %v, want at most %v", took, limit)
			}
		})
	}
}
