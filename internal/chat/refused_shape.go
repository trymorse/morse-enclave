package chat

import (
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"

	"morse/backend/internal/toolschema"
)

type RefusedShape struct {
	BodyBytes                 int
	Roles                     string
	Tools                     int
	ToolCalls                 int
	Images                    int
	RequestFields             string
	SchemaKeywords            string
	Effort                    string
	OutputLimit               int
	AssistantMissingReasoning bool
}

var roleBuckets = [...]string{"system", "developer", "user", "assistant", "tool", "other"}

var knownRequestFieldList = []string{
	"audio",
	"carry_reasoning",
	"frequency_penalty",
	"logit_bias",
	"logprobs",
	"max_completion_tokens",
	"max_tokens",
	"messages",
	"metadata",
	"min_p",
	"modalities",
	"model",
	"models",
	"n",
	"parallel_tool_calls",
	"prediction",
	"presence_penalty",
	"privacy_veil",
	"prompt_cache_key",
	"prompt_cache_retention",
	"provider",
	"reasoning",
	"reasoning_effort",
	"repetition_penalty",
	"response_format",
	"seed",
	"service_tier",
	"stop",
	"store",
	"stream",
	"stream_options",
	"temperature",
	"tool_choice",
	"tools",
	"top_a",
	"top_k",
	"top_logprobs",
	"top_p",
	"user",
	"verbosity",
	"web_search_options",
}

var knownSchemaKeywordList = []string{
	"$anchor",
	"$comment",
	"$defs",
	"$dynamicAnchor",
	"$dynamicRef",
	"$id",
	"$recursiveAnchor",
	"$recursiveRef",
	"$ref",
	"$schema",
	"$vocabulary",
	"additionalItems",
	"additionalProperties",
	"allOf",
	"anyOf",
	"const",
	"contains",
	"contentEncoding",
	"contentMediaType",
	"contentSchema",
	"default",
	"definitions",
	"dependencies",
	"dependentRequired",
	"dependentSchemas",
	"deprecated",
	"description",
	"else",
	"enum",
	"examples",
	"exclusiveMaximum",
	"exclusiveMinimum",
	"format",
	"id",
	"if",
	"items",
	"maxContains",
	"maxItems",
	"maxLength",
	"maxProperties",
	"maximum",
	"minContains",
	"minItems",
	"minLength",
	"minProperties",
	"minimum",
	"multipleOf",
	"not",
	"nullable",
	"oneOf",
	"pattern",
	"patternProperties",
	"prefixItems",
	"properties",
	"propertyNames",
	"readOnly",
	"required",
	"strict",
	"then",
	"title",
	"type",
	"unevaluatedItems",
	"unevaluatedProperties",
	"uniqueItems",
	"writeOnly",
}

func (c Call) RefusedShape() RefusedShape {
	shape := RefusedShape{
		BodyBytes:     c.Size(),
		RequestFields: knownRequestFields(c.FieldNames()),
		OutputLimit:   max(c.OutputLimit, 0),
	}
	if idx := slices.Index(EffortLadder, c.Effort()); idx >= 0 {
		shape.Effort = EffortLadder[idx]
	}
	shape.Roles, shape.ToolCalls, shape.Images, shape.AssistantMissingReasoning = summarizeRefusedMessages(c.Request)
	shape.Tools, shape.SchemaKeywords = summarizeRefusedSchemas(c.Request)
	return shape
}

func (s RefusedShape) VisitAttrs(onString func(k, v string), onInt func(k string, v int), onBool func(k string, v bool)) {
	onInt("body_bytes", s.BodyBytes)
	if s.Roles != "" {
		onString("roles", s.Roles)
	}
	onInt("tools", s.Tools)
	onInt("tool_calls", s.ToolCalls)
	onInt("images", s.Images)
	if s.RequestFields != "" {
		onString("request_fields", s.RequestFields)
	}
	if s.SchemaKeywords != "" {
		onString("schema_keywords", s.SchemaKeywords)
	}
	if s.Effort != "" {
		onString("effort", s.Effort)
	}
	onInt("output_limit", s.OutputLimit)
	onBool("assistant_missing_reasoning", s.AssistantMissingReasoning)
}

func summarizeRefusedMessages(req *Request) (roles string, toolCalls, images int, missingReasoning bool) {
	msgs, err := req.Messages()
	if err != nil {
		return "", 0, 0, false
	}
	var counts [len(roleBuckets)]int
	for _, m := range msgs {
		counts[roleBucketIndex(m.Role)]++
		if m.Role == "assistant" {
			toolCalls += countAssistantToolCalls(m)
			missingReasoning = missingReasoning || m.ReplayedReasoning() == ""
		}
		images += countMessageImages(m)
	}
	return formatRoleCounts(counts), toolCalls, images, missingReasoning
}

func countAssistantToolCalls(m Message) int {
	rawCalls := m.ToolCalls()
	if len(rawCalls) == 0 {
		return 0
	}
	var calls []json.RawMessage
	if json.Unmarshal(rawCalls, &calls) != nil {
		return 0
	}
	return len(calls)
}

func countMessageImages(m Message) int {
	n := 0
	for _, p := range m.Parts() {
		if p.Type == "image_url" || p.ImageURL() != nil {
			n++
		}
	}
	return n
}

func formatRoleCounts(counts [len(roleBuckets)]int) string {
	parts := make([]string, 0, len(roleBuckets))
	for i, n := range counts {
		if n > 0 {
			parts = append(parts, roleBuckets[i]+":"+strconv.Itoa(n))
		}
	}
	return strings.Join(parts, ",")
}

func roleBucketIndex(role string) int {
	switch role {
	case "system":
		return 0
	case "developer":
		return 1
	case "user":
		return 2
	case "assistant":
		return 3
	case "tool":
		return 4
	default:
		return 5
	}
}

func knownRequestFields(names []string) string {
	found := make(map[string]struct{}, len(names))
	hasOther := false
	for _, name := range names {
		if idx, ok := slices.BinarySearch(knownRequestFieldList, name); ok {
			found[knownRequestFieldList[idx]] = struct{}{}
		} else {
			hasOther = true
		}
	}
	if hasOther {
		found["other"] = struct{}{}
	}
	return strings.Join(slices.Sorted(maps.Keys(found)), ",")
}

func summarizeRefusedSchemas(req *Request) (toolCount int, keywords string) {
	found := map[string]struct{}{}
	hasOther := false
	visit := func(key string) {
		if idx, ok := slices.BinarySearch(knownSchemaKeywordList, key); ok {
			found[knownSchemaKeywordList[idx]] = struct{}{}
		} else {
			hasOther = true
		}
	}
	if rawTools, ok := req.Field("tools"); ok {
		toolCount = toolschema.WalkToolsSchemas(rawTools, visit)
	}
	if rawRF, ok := req.Field("response_format"); ok {
		toolschema.WalkResponseFormatSchema(rawRF, visit)
	}
	if hasOther {
		found["other"] = struct{}{}
	}
	return toolCount, strings.Join(slices.Sorted(maps.Keys(found)), ",")
}
