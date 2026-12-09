package apierr

import (
	"fmt"
	"regexp"
	"strings"
)

var allowedUpstreamParams = map[string]bool{
	"messages":              true,
	"model":                 true,
	"max_tokens":            true,
	"max_completion_tokens": true,
	"temperature":           true,
	"top_p":                 true,
	"top_k":                 true,
	"min_p":                 true,
	"stop":                  true,
	"seed":                  true,
	"frequency_penalty":     true,
	"presence_penalty":      true,
	"repetition_penalty":    true,
	"logit_bias":            true,
	"response_format":       true,
	"tools":                 true,
	"tool_choice":           true,
	"parallel_tool_calls":   true,
	"reasoning_effort":      true,
}

var samplingParams = map[string]bool{
	"temperature":        true,
	"top_p":              true,
	"top_k":              true,
	"min_p":              true,
	"stop":               true,
	"seed":               true,
	"frequency_penalty":  true,
	"presence_penalty":   true,
	"repetition_penalty": true,
	"logit_bias":         true,
}

var (
	samplingParamMention = regexp.MustCompile(`\b(temperature|top_p|top_k|min_p|stop|seed|frequency_penalty|presence_penalty|repetition_penalty|logit_bias)\b`)
	unsupportedHint      = regexp.MustCompile(`(?i)\b(not supported|unsupported|does not support|only supports|cannot be set|cannot be used|must be 1|fixed to)\b`)
	schemaKeyword        = regexp.MustCompile(`^\$?[A-Za-z]{1,32}$`)
	schemaKeywordMention = regexp.MustCompile(`(?i)\bkeyword\s+['"` + "`" + `]?(\$?[A-Za-z]{1,32})['"` + "`" + `]?`)
	responseFormatHint   = regexp.MustCompile(`(?i)\b(response_format|json_schema|json schema|structured output)\b`)
	toolPairingHint      = regexp.MustCompile(`(?i)(tool_call_id|tool_use_id|role['"]?\s*(?:is\s+)?['"]?tool['"]?\s+must follow|tool\s+(?:message|result)\s+without|unexpected\s+tool_use_id|missing\s+tool\s+result)`)
	toolChoiceHint       = regexp.MustCompile(`(?i)\btool_choice\b`)
	duplicateToolHint    = regexp.MustCompile(`(?i)duplicate\s+(?:tool|function)`)
	tooManyToolsHint     = regexp.MustCompile(`(?i)(too many tools|maximum\s+(?:number of\s+)?tools|at most \d+ tools)`)
	toolsHint            = regexp.MustCompile(`(?i)\b(tools|function calling|tool\s+(?:name|schema|definition)|function\s+(?:name|schema|parameters))\b`)
	maxTokensHint        = regexp.MustCompile(`(?i)\b(max_tokens|max_completion_tokens|max_output_tokens)\b`)
	messageOrderHint     = regexp.MustCompile(`(?i)(roles?\s+must\s+alternate|must\s+alternate|consecutive\s+(?:user|assistant)\s+messages?|conversation\s+must\s+start|first\s+message\s+must|messages?\s+must\s+not\s+be\s+empty|empty\s+content|content\s+(?:must\s+not\s+be\s+empty|cannot\s+be\s+empty|is\s+empty)|must\s+have\s+non-empty|invalid\s+role)`)
)

func classifyUpstream400(reply vendorReply) (Error, bool) {
	// why: context-overflow wording mentioning max_tokens is handled only on 400 in SanitizedUpstreamError and must not map to invalid_parameter on 422.
	if reply.overflowsContext() {
		return Error{}, false
	}
	if e, ok := classifyResponseFormat(reply); ok {
		return e, true
	}
	if e, ok := classifyToolError(reply); ok {
		return e, true
	}
	if e, ok := classifyMaxTokens(reply); ok {
		return e, true
	}
	if e, ok := classifySampling(reply); ok {
		return e, true
	}
	if e, ok := classifyMessages(reply); ok {
		return e, true
	}
	if param := strings.TrimSpace(reply.param); allowedUpstreamParams[param] {
		return InvalidParameter(fmt.Sprintf("The %s parameter is invalid for this model.", param)).Naming(param), true
	}
	return Error{}, false
}

func classifyResponseFormat(reply vendorReply) (Error, bool) {
	if reply.param != "response_format" && !responseFormatHint.MatchString(reply.message) {
		return Error{}, false
	}
	if m := schemaKeywordMention.FindStringSubmatch(reply.message); m != nil && schemaKeyword.MatchString(m[1]) {
		msg := fmt.Sprintf("This model cannot enforce the JSON Schema keyword %s in the response_format schema. Send a schema without it, or use response_format json_object.", m[1])
		return Invalid(400, "unsupported_parameter", msg).Naming("response_format"), true
	}
	if unsupportedHint.MatchString(reply.message) {
		return Invalid(400, "unsupported_parameter", "This model does not support the requested response_format.").Naming("response_format"), true
	}
	return Invalid(400, "invalid_request", "The response_format schema is invalid for this model. Check the JSON Schema structure and required fields.").Naming("response_format"), true
}

func classifyToolError(reply vendorReply) (Error, bool) {
	if toolPairingHint.MatchString(reply.message) {
		return Invalid(400, "invalid_request", "A tool message in messages does not match a preceding assistant tool call.").Naming("messages"), true
	}
	if reply.param == "tool_choice" || toolChoiceHint.MatchString(reply.message) {
		if unsupportedHint.MatchString(reply.message) {
			return Invalid(400, "unsupported_parameter", "This model does not support the requested tool_choice setting.").Naming("tool_choice"), true
		}
		return Invalid(400, "invalid_request", "The tool_choice parameter is invalid or names a function not defined in tools.").Naming("tool_choice"), true
	}
	if reply.param != "tools" && !toolsHint.MatchString(reply.message) {
		return Error{}, false
	}
	if duplicateToolHint.MatchString(reply.message) {
		return Invalid(400, "invalid_request", "The tools list contains duplicate function names. Each tool name must be unique.").Naming("tools"), true
	}
	if tooManyToolsHint.MatchString(reply.message) {
		return Invalid(400, "invalid_request", "The tools list exceeds this model's maximum number of tools. Send fewer tools.").Naming("tools"), true
	}
	if unsupportedHint.MatchString(reply.message) {
		return Invalid(400, "unsupported_parameter", "This model does not support the requested tools configuration.").Naming("tools"), true
	}
	return Invalid(400, "invalid_request", "A tool definition in tools has an invalid name or parameter schema.").Naming("tools"), true
}

func classifyMaxTokens(reply vendorReply) (Error, bool) {
	if reply.param != "max_tokens" && reply.param != "max_completion_tokens" && !maxTokensHint.MatchString(reply.message) {
		return Error{}, false
	}
	return InvalidParameter("max_tokens is out of range for this model.").Naming("max_tokens"), true
}

func classifySampling(reply vendorReply) (Error, bool) {
	param := ""
	if samplingParams[reply.param] {
		param = reply.param
	} else if m := samplingParamMention.FindStringSubmatch(reply.message); m != nil && samplingParams[m[1]] {
		param = m[1]
	}
	if param == "" {
		return Error{}, false
	}
	if unsupportedHint.MatchString(reply.message) {
		return Invalid(400, "unsupported_parameter", fmt.Sprintf("This model does not support the requested %s setting.", param)).Naming(param), true
	}
	return InvalidParameter(fmt.Sprintf("The %s parameter value is out of range or invalid for this model.", param)).Naming(param), true
}

func classifyMessages(reply vendorReply) (Error, bool) {
	if !messageOrderHint.MatchString(reply.message) {
		return Error{}, false
	}
	return Invalid(400, "invalid_request", "The messages array has an invalid role order or empty content for this model.").Naming("messages"), true
}
