package toolschema

import (
	"encoding/json"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"morse/backend/internal/jsonx"
)

// why: Relace compiles the schema of every tool a chat may call into a grammar, and answers the spellings below with
// "Invalid request", code 400 (synthetic requests of 2026-12-26). It takes the spelling each is rewritten to, which allows
// the same arguments.

func Respell(tools json.RawMessage) (json.RawMessage, bool) {
	var list []json.RawMessage
	if json.Unmarshal(tools, &list) != nil {
		return tools, false
	}
	changed := false
	for i, raw := range list {
		if tool, ok := respellTool(raw); ok {
			list[i], changed = tool, true
		}
	}
	if !changed {
		return tools, false
	}
	return jsonx.Encode(list), true
}

func respellTool(raw json.RawMessage) (json.RawMessage, bool) {
	tool, err := parse(raw)
	if err != nil {
		return nil, false
	}
	var s speller
	if parameters := member(member(tool, "function"), "parameters"); parameters != nil {
		s.survey(parameters)
		s.schema(parameters)
	}
	if !s.changed {
		return nil, false
	}
	return write(nil, tool), true
}

func member(v any, name string) any {
	o, ok := v.(*object)
	if !ok {
		return nil
	}
	return o.values[name]
}

type speller struct {
	changed bool
	// why: a $ref names a tuple's place by its keyword, so moving that tuple to prefixItems would break the $ref.
	pointsIntoTuple bool
	// why: unevaluatedProperties skips what additionalProperties already judged, so adding one would change its answer.
	judgesUnevaluated bool
	hasOldWords       bool
	declaresOldDraft  bool
	needsOldDraft     bool
}

// why: JSON Schema 2020-12 dropped these words, and a schema that names an older draft gives its other words that draft's
// meaning (https://json-schema.org/draft/2020-12/release-notes), so a schema moves to 2020-12 whole or stays as it is.
func (s *speller) movesDraft() bool {
	return s.hasOldWords && !s.pointsIntoTuple && (!s.declaresOldDraft || !s.needsOldDraft)
}

func (s *speller) survey(v any) {
	switch v := v.(type) {
	case *object:
		s.surveyObject(v)
		for _, child := range v.values {
			s.survey(child)
		}
	case []any:
		for _, child := range v {
			s.survey(child)
		}
	}
}

func (s *speller) surveyObject(node *object) {
	ref, _ := node.values["$ref"].(string)
	if strings.Contains(ref, "/items/") || strings.Contains(ref, "/additionalItems") {
		s.pointsIntoTuple = true
	}
	if _, ok := node.values["unevaluatedProperties"]; ok {
		s.judgesUnevaluated = true
	}
	if namesOldDraft(node) {
		s.declaresOldDraft = true
	}
	_, tuple := node.values["items"].([]any)
	_, lower := node.values["exclusiveMinimum"].(bool)
	_, upper := node.values["exclusiveMaximum"].(bool)
	s.hasOldWords = s.hasOldWords || tuple || lower || upper
	_, oldID := node.values["id"].(string)
	s.needsOldDraft = s.needsOldDraft || oldID || hasDependencies(node) || ref != "" && refNeedsOldDraft(node, ref)
}

func namesOldDraft(node *object) bool {
	draft, ok := node.values["$schema"].(string)
	return ok && !strings.Contains(draft, "/2020-12/")
}

// why: a property may be called dependencies too; its schema holds a word such as type, whose value is a string.
func hasDependencies(node *object) bool {
	named, ok := node.values["dependencies"].(*object)
	if !ok {
		return false
	}
	for _, value := range named.values {
		if _, text := value.(string); text {
			return false
		}
	}
	return true
}

var besideRef = []string{"$ref", "$schema", "$defs", "definitions", "$comment", "title", "description", "default", "examples"}

// why: drafts up to 7 ignore the words beside a $ref and let $id name an anchor; 2020-12 does neither.
func refNeedsOldDraft(node *object, ref string) bool {
	if ref != "#" && !strings.HasPrefix(ref, "#/") {
		return true
	}
	return slices.ContainsFunc(node.names, func(name string) bool { return !slices.Contains(besideRef, name) })
}

var (
	schemaKeys     = []string{"additionalItems", "additionalProperties", "contains", "else", "if", "items", "not", "propertyNames", "then", "unevaluatedItems", "unevaluatedProperties"}
	schemaListKeys = []string{"allOf", "anyOf", "items", "oneOf", "prefixItems"}
	schemaMapKeys  = []string{"$defs", "definitions", "dependencies", "dependentSchemas", "patternProperties", "properties"}
)

const maxWalkDepth = 64

func WalkToolsSchemas(raw []byte, visit func(keyword string)) int {
	parsed, err := parse(raw)
	if err != nil {
		return 0
	}
	list, ok := parsed.([]any)
	if !ok {
		return 0
	}
	for _, item := range list {
		if params := member(member(item, "function"), "parameters"); params != nil {
			walkSchemaKeywords(params, 0, visit)
		}
	}
	return len(list)
}

func WalkResponseFormatSchema(raw []byte, visit func(keyword string)) {
	parsed, err := parse(raw)
	if err != nil {
		return
	}
	if schema := member(member(parsed, "json_schema"), "schema"); schema != nil {
		walkSchemaKeywords(schema, 0, visit)
	}
}

func walkSchemaKeywords(v any, depth int, visit func(keyword string)) {
	if depth >= maxWalkDepth {
		return
	}
	node, ok := v.(*object)
	if !ok {
		return
	}
	for _, name := range node.names {
		visit(name)
	}
	for _, key := range schemaKeys {
		walkSchemaKeywords(node.values[key], depth+1, visit)
	}
	for _, key := range schemaListKeys {
		list, _ := node.values[key].([]any)
		for _, child := range list {
			walkSchemaKeywords(child, depth+1, visit)
		}
	}
	for _, key := range schemaMapKeys {
		if named, ok := node.values[key].(*object); ok {
			for _, child := range named.values {
				walkSchemaKeywords(child, depth+1, visit)
			}
		}
	}
}

func (s *speller) schema(v any) {
	node, ok := v.(*object)
	if !ok {
		return
	}
	if s.movesDraft() && namesOldDraft(node) {
		node.drop("$schema")
	}
	s.dropNulls(node)
	s.emptyProperties(node)
	s.tuple(node)
	s.bound(node, lowerBound)
	s.bound(node, upperBound)
	s.minProperties(node)
	s.pattern(node)
	s.children(node)
}

func (s *speller) children(node *object) {
	for _, key := range schemaKeys {
		s.schema(node.values[key])
	}
	for _, key := range schemaListKeys {
		list, _ := node.values[key].([]any)
		for _, child := range list {
			s.schema(child)
		}
	}
	for _, key := range schemaMapKeys {
		if named, ok := node.values[key].(*object); ok {
			s.named(named)
		}
	}
}

func (s *speller) named(schemas *object) {
	for name, child := range schemas.values {
		if child == nil {
			schemas.values[name], s.changed = &object{}, true
		}
		s.schema(child)
	}
}

func (s *speller) dropNulls(node *object) {
	if node.retain(func(key string, value any) bool {
		return value != nil || key == "const" || key == "default"
	}) {
		s.changed = true
	}
}

// why: PHP writes an empty map as [].
func (s *speller) emptyProperties(node *object) {
	if list, ok := node.values["properties"].([]any); ok && len(list) == 0 {
		node.values["properties"], s.changed = &object{}, true
	}
}

// why: JSON Schema 2020-12 renamed the array form of items to prefixItems, and additionalItems to items.
func (s *speller) tuple(node *object) {
	places, ok := node.values["items"].([]any)
	if _, has := node.values["prefixItems"]; !ok || has || !s.movesDraft() {
		return
	}
	s.changed = true
	if len(places) > 0 {
		node.rename("items", "prefixItems")
	} else {
		node.drop("items")
	}
	if _, has := node.values["additionalItems"]; has {
		node.rename("additionalItems", "items")
	}
}

type boundWords struct {
	inclusive, exclusive string
	inside, outside      func(float64) float64
}

var (
	lowerBound = boundWords{inclusive: "minimum", exclusive: "exclusiveMinimum", inside: math.Ceil, outside: math.Floor}
	upperBound = boundWords{inclusive: "maximum", exclusive: "exclusiveMaximum", inside: math.Floor, outside: math.Ceil}
)

// why: draft 4 writes an exclusive bound as a flag beside the bound, and later drafts as a number of its own.
func (s *speller) bound(node *object, w boundWords) {
	if flag, ok := node.values[w.exclusive].(bool); ok {
		if !s.movesDraft() {
			return
		}
		node.drop(w.exclusive)
		if _, has := node.values[w.inclusive]; has && flag {
			node.rename(w.inclusive, w.exclusive)
		}
		s.changed = true
	}
	if !integersOnly(node.values["type"]) {
		return
	}
	s.wholeBound(node, w.inclusive, w.inside)
	s.wholeBound(node, w.exclusive, w.outside)
}

func (s *speller) wholeBound(node *object, key string, round func(float64) float64) {
	limit, _ := node.values[key].(json.Number)
	f, err := limit.Float64()
	if err != nil || f == math.Trunc(f) {
		return
	}
	// why: adding 0 turns the -0 that rounding -0.5 up gives into 0.
	node.values[key], s.changed = json.Number(strconv.FormatFloat(round(f)+0, 'f', -1, 64)), true
}

func integersOnly(kind any) bool {
	kinds, ok := kind.([]any)
	if !ok {
		return kind == "integer"
	}
	return slices.Contains(kinds, "integer") && !slices.Contains(kinds, "number")
}

// why: Relace refuses a minProperties the named properties cannot reach unless additionalProperties is written out, though
// JSON Schema's default for it is true.
func (s *speller) minProperties(node *object) {
	least, ok := node.values["minProperties"].(json.Number)
	if !ok || s.judgesUnevaluated || !takesObjects(node.values["type"]) {
		return
	}
	for _, key := range []string{"additionalProperties", "patternProperties", "propertyNames"} {
		if _, has := node.values[key]; has {
			return
		}
	}
	named := 0
	if properties, ok := node.values["properties"].(*object); ok {
		named = len(properties.names)
	}
	if n, err := least.Float64(); err == nil && n > float64(named) {
		node.set("additionalProperties", true)
		s.changed = true
	}
}

func takesObjects(kind any) bool {
	kinds, ok := kind.([]any)
	return kind == nil || kind == "object" || ok && slices.Contains(kinds, "object")
}

func (s *speller) pattern(node *object) {
	pattern, ok := node.values["pattern"].(string)
	if !ok {
		return
	}
	if spelled := escapeLooseDashes(pattern); spelled != pattern {
		node.values["pattern"], s.changed = spelled, true
	}
}

type patternAtoms struct {
	pattern   string
	lastBrace int
}

func (a patternAtoms) at(pos int) string {
	rest := a.pattern[pos:]
	if rest == "" {
		return ""
	}
	if rest[0] != '\\' {
		_, size := utf8.DecodeRuneInString(rest)
		return rest[:size]
	}
	if len(rest) == 1 {
		return rest
	}
	if named := a.namedEscape(pos); named > 0 {
		return rest[:named]
	}
	_, size := utf8.DecodeRuneInString(rest[1:])
	return rest[:1+size]
}

func (a patternAtoms) namedEscape(pos int) int {
	rest := a.pattern[pos:]
	if rest[1] == 'x' && isHexPrefix(rest[2:], 2) {
		return 4
	}
	if rest[1] == 'u' && isHexPrefix(rest[2:], 4) {
		return 6
	}
	if rest[1] == 'c' && len(rest) >= 3 && isASCIIAlpha(rest[2]) {
		return 3
	}
	// why: checking lastBrace once keeps repeated unended \p{ runs from scanning the tail each time.
	if (rest[1] == 'p' || rest[1] == 'P') && len(rest) >= 3 && rest[2] == '{' && pos+3 <= a.lastBrace {
		return 4 + strings.IndexByte(rest[3:], '}')
	}
	return 0
}

func isHexDigit(b byte) bool {
	return '0' <= b && b <= '9' || 'a' <= b && b <= 'f' || 'A' <= b && b <= 'F'
}

func isHexPrefix(s string, n int) bool {
	if len(s) < n {
		return false
	}
	for i := range n {
		if !isHexDigit(s[i]) {
			return false
		}
	}
	return true
}

func isASCIIAlpha(b byte) bool {
	return 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z'
}

func isShorthand(atom string) bool {
	return len(atom) == 2 && atom[0] == '\\' && strings.IndexByte("wWdDsS", atom[1]) >= 0
}

// why: JavaScript reads the dash in [\w-.] as a plain dash, with the character after it on its own, so the next dash is
// plain too (https://tc39.es/ecma262/#sec-regular-expression-patterns-semantics). Relace refuses it as half a range.
func escapeLooseDashes(pattern string) string {
	var out strings.Builder
	out.Grow(len(pattern))
	atoms := patternAtoms{pattern: pattern, lastBrace: strings.LastIndexByte(pattern, '}')}
	inBrackets, plainDash := false, false
	for pos := 0; pos < len(pattern); {
		atom := atoms.at(pos)
		pos += len(atom)
		if !inBrackets {
			inBrackets = atom == "["
			out.WriteString(atom)
			if inBrackets && pos < len(pattern) && pattern[pos] == '^' {
				out.WriteByte('^')
				pos++
			}
			continue
		}
		out.WriteString(escapedDash(atom, plainDash))
		plainDash = false
		if atom == "]" {
			inBrackets = false
			continue
		}
		end := ""
		if pos < len(pattern) && pattern[pos] == '-' {
			end = atoms.at(pos + 1)
		}
		if end == "" || end == "]" {
			continue
		}
		pos += 1 + len(end)
		plainDash = isShorthand(atom) || isShorthand(end)
		out.WriteString(escapedDash("-", plainDash))
		out.WriteString(escapedDash(end, plainDash))
	}
	return out.String()
}

func escapedDash(atom string, plain bool) string {
	if atom == "-" && plain {
		return `\-`
	}
	return atom
}
