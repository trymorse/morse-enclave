package apierr_test

import (
	"net/http/httptest"
	"strings"
	"testing"

	"morse/backend/internal/apierr"
)

func TestARefusalAResendCannotFixSaysSoAndOneItMayFixDoesNot(t *testing.T) {
	for status, want := range map[int]string{400: "false", 401: "false", 403: "false", 404: "false", 413: "false", 422: "false", 402: "", 409: "", 429: "", 500: "", 502: "", 503: ""} {
		rec := httptest.NewRecorder()
		apierr.WriteError(rec, apierr.Error{Status: status, Type: "t", Code: "c", Message: "m"})
		if got := rec.Header().Get(apierr.HeaderShouldRetry); got != want || rec.Code != status {
			t.Errorf("status %d: %s = %q with status %d, want %q", status, apierr.HeaderShouldRetry, got, rec.Code, want)
		}
	}
}

func TestAStringErrorBodyLogsItsTopLevelCodeAndStaysUnclassifiedByIt(t *testing.T) {
	body := []byte(`{"code":"The caller does not have permission to execute the specified operation","error":"words"}`)
	if got := apierr.VendorCodeOf(body); got != "" {
		t.Errorf("VendorCodeOf %q, want none: routing must not read the top-level code", got)
	}
	if got := apierr.VendorCodeToLog(body); got == "" {
		t.Errorf("VendorCodeToLog empty, want the top-level code")
	}
	if got := apierr.SanitizedUpstreamError(403, body); got != apierr.ErrUpstreamRefused {
		t.Errorf("403 classed %v, want upstream_refused as before", got)
	}
}

func TestSanitizedUpstream400ClassifiesSafeCategoriesAndNamesParam(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		body      string
		wantCode  string
		wantParam string
		wantInMsg string
	}{
		{
			name:      "unsupported sampling parameter",
			status:    400,
			body:      `{"error":{"message":"Unsupported value: 'temperature' does not support 0.5 with this model. Only the default (1) value is supported.","type":"invalid_request_error","param":"temperature"}}`,
			wantCode:  "unsupported_parameter",
			wantParam: "temperature",
			wantInMsg: "temperature",
		},
		{
			name:      "invalid sampling parameter range on 422",
			status:    422,
			body:      `{"error":{"message":"top_p must be between 0 and 1","param":"top_p"}}`,
			wantCode:  "invalid_parameter",
			wantParam: "top_p",
			wantInMsg: "top_p",
		},
		{
			name:      "response_format unsupported JSON Schema keyword",
			status:    400,
			body:      `{"error":{"message":"Invalid schema for response_format: unsupported keyword 'patternProperties'","param":"response_format"}}`,
			wantCode:  "unsupported_parameter",
			wantParam: "response_format",
			wantInMsg: "patternProperties",
		},
		{
			name:      "response_format invalid schema",
			status:    400,
			body:      `{"error":{"message":"Invalid JSON schema in response_format: missing required property","param":"response_format"}}`,
			wantCode:  "invalid_request",
			wantParam: "response_format",
			wantInMsg: "response_format",
		},
		{
			name:      "duplicate tools",
			status:    400,
			body:      `{"error":{"message":"Duplicate tool name 'get_weather' in tools","param":"tools"}}`,
			wantCode:  "invalid_request",
			wantParam: "tools",
			wantInMsg: "tools",
		},
		{
			name:      "too many tools",
			status:    400,
			body:      `{"error":{"message":"Too many tools supplied; maximum 128 tools allowed","param":"tools"}}`,
			wantCode:  "invalid_request",
			wantParam: "tools",
			wantInMsg: "tools",
		},
		{
			name:      "unsupported tool_choice",
			status:    400,
			body:      `{"error":{"message":"tool_choice is not supported when thinking is enabled","param":"tool_choice"}}`,
			wantCode:  "unsupported_parameter",
			wantParam: "tool_choice",
			wantInMsg: "tool_choice",
		},
		{
			name:      "mismatched tool_call_id",
			status:    400,
			body:      `{"error":{"message":"An assistant message with 'tool_calls' must be followed by tool messages responding to each 'tool_call_id'."}}`,
			wantCode:  "invalid_request",
			wantParam: "messages",
			wantInMsg: "messages",
		},
		{
			name:      "role alternation error",
			status:    400,
			body:      `{"error":{"message":"Conversation roles must alternate user/assistant/user/assistant"}}`,
			wantCode:  "invalid_request",
			wantParam: "messages",
			wantInMsg: "messages",
		},
		{
			name:      "max_tokens range error",
			status:    400,
			body:      `{"error":{"message":"max_tokens: 999999 > 65536, which is the maximum allowed","param":"max_tokens"}}`,
			wantCode:  "invalid_parameter",
			wantParam: "max_tokens",
			wantInMsg: "max_tokens",
		},
		{
			name:      "context overflow still wins over max_tokens",
			status:    400,
			body:      `{"error":{"message":"'max_tokens' or 'max_completion_tokens' is too large: 9000. This model's maximum context length is 8192 tokens."}}`,
			wantCode:  "context_length_exceeded",
			wantParam: "",
			wantInMsg: "too long",
		},
		{
			name:      "422 context overflow wording is not misclassified as max_tokens",
			status:    422,
			body:      `{"error":{"message":"'max_tokens' or 'max_completion_tokens' is too large: 9000. This model's maximum context length is 8192 tokens."}}`,
			wantCode:  "invalid_request",
			wantParam: "",
			wantInMsg: "rejected the request",
		},
		{
			name:      "allowlisted error.param fallback",
			status:    400,
			body:      `{"error":{"message":"Invalid value for parameter","param":"reasoning_effort"}}`,
			wantCode:  "invalid_parameter",
			wantParam: "reasoning_effort",
			wantInMsg: "reasoning_effort",
		},
		{
			name:      "non-allowlisted error.param falls back to generic invalid_request",
			status:    400,
			body:      `{"error":{"message":"Bad internal field","param":"internal_vendor_knob"}}`,
			wantCode:  "invalid_request",
			wantParam: "",
			wantInMsg: "rejected the request",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := apierr.SanitizedUpstreamError(tc.status, []byte(tc.body))
			if got.Status != 400 || got.Code != tc.wantCode || got.Param != tc.wantParam {
				t.Errorf("got (%d, %q, param=%q), want (400, %q, param=%q); msg=%q", got.Status, got.Code, got.Param, tc.wantCode, tc.wantParam, got.Message)
			}
			if !strings.Contains(got.Message, tc.wantInMsg) {
				t.Errorf("message %q does not contain %q", got.Message, tc.wantInMsg)
			}
		})
	}
}

func TestImageVendorCodesMapToSpecificMessagesErrors(t *testing.T) {
	codes := []string{
		"invalid_image",
		"invalid_image_format",
		"invalid_base64_image",
		"invalid_image_url",
		"image_too_large",
		"image_too_small",
		"image_parse_error",
		"invalid_image_mode",
		"image_file_too_large",
		"unsupported_image_media_type",
		"empty_image_file",
		"failed_to_download_image",
		"image_file_not_found",
	}
	for _, code := range codes {
		body := []byte(`{"error":{"code":"` + code + `","message":"secret prompt text from vendor.internal.example"}}`)
		got := apierr.SanitizedUpstreamError(400, body)
		if got.Code != code || got.Param != "messages" || !strings.Contains(got.Message, "messages") {
			t.Errorf("%s: got (%q, param=%q, msg=%q), want code=%q param=messages", code, got.Code, got.Param, got.Message, code)
		}
		if strings.Contains(got.Message, "secret") || strings.Contains(got.Message, "vendor.internal.example") {
			t.Errorf("%s: leaked vendor text in %q", code, got.Message)
		}
	}
}

func TestSanitizedUpstream400NeverLeaksPromptOrVendorDetails(t *testing.T) {
	const promptCanary = "TOP-SECRET-USER-PROMPT-99182"
	const vendorHost = "gpu-cluster-7.secretvendor.internal"
	const internalModel = "vendor/private-ckpt-v9"

	fixtures := []string{
		`{"error":{"message":"temperature is not supported for ` + internalModel + ` on ` + vendorHost + ` near '` + promptCanary + `'","param":"temperature"}}`,
		`{"error":{"message":"Invalid response_format schema keyword '` + promptCanary + `' on ` + vendorHost + `","param":"response_format"}}`,
		`{"error":{"message":"Invalid tool_choice '` + promptCanary + `' for ` + internalModel + `","param":"tool_choice"}}`,
		`{"error":{"message":"Duplicate tool '` + promptCanary + `' on ` + vendorHost + `","param":"tools"}}`,
		`{"error":{"message":"Empty content in messages: ` + promptCanary + ` (` + vendorHost + `)"}}`,
		`{"error":{"message":"Unrecognized error echoing ` + promptCanary + ` from ` + vendorHost + `","param":"` + promptCanary + `"}}`,
	}
	for _, fixture := range fixtures {
		got := apierr.SanitizedUpstreamError(400, []byte(fixture))
		env := string(got.Envelope())
		for _, secret := range []string{promptCanary, vendorHost, internalModel} {
			if strings.Contains(env, secret) {
				t.Errorf("fixture %s leaked %q in envelope %s", fixture, secret, env)
			}
		}
	}
}
