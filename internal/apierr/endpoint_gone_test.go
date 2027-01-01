package apierr_test

import (
	"testing"

	"morse/backend/internal/apierr"
)

func TestVendor404ModelNotFoundIsEndpointGone(t *testing.T) {
	t.Log("intent: a host 404 with type or code model_not_found, or top-level reason MODEL_NOT_FOUND (#4918), maps to ErrEndpointGone while other 404s and non-404s do not")
	cases := []struct {
		name   string
		status int
		body   string
		want   apierr.Error
	}{
		{
			name:   "lyber 404 with type and code model_not_found",
			status: 404,
			body:   `{"error":{"message":"Model is not in the current public offering","type":"model_not_found","code":"model_not_found"}}`,
			want:   apierr.ErrEndpointGone,
		},
		{
			name:   "phala 404 with type model_not_found",
			status: 404,
			body:   `{"error":{"message":"no route available for model","type":"model_not_found"}}`,
			want:   apierr.ErrEndpointGone,
		},
		{
			name:   "openai 404 with code model_not_found",
			status: 404,
			body:   `{"error":{"message":"The model 'foo' does not exist","type":"invalid_request_error","code":"model_not_found"}}`,
			want:   apierr.ErrEndpointGone,
		},
		{
			name:   "novita 404 with top-level reason MODEL_NOT_FOUND",
			status: 404,
			body:   `{"code":404,"reason":"MODEL_NOT_FOUND","message":"model not found","metadata":{"reason":"model: moonshotai/kimi-k2.6 not found"}}`,
			want:   apierr.ErrEndpointGone,
		},
		{
			name:   "novita 403 with reason MODEL_NOT_FOUND is not endpoint gone",
			status: 403,
			body:   `{"code":403,"reason":"MODEL_NOT_FOUND","message":"model not found","metadata":{"reason":"model: moonshotai/kimi-k2.6 not found"}}`,
			want:   apierr.ErrUpstreamRefused,
		},
		{
			name:   "404 with another top-level reason stays upstream_refused",
			status: 404,
			body:   `{"code":404,"reason":"NOT_FOUND","message":"not found"}`,
			want:   apierr.ErrUpstreamRefused,
		},
		{
			name:   "bare 404 stays upstream_refused",
			status: 404,
			body:   ``,
			want:   apierr.ErrUpstreamRefused,
		},
		{
			name:   "other 404 error stays upstream_refused",
			status: 404,
			body:   `{"error":{"message":"Not found","type":"not_found_error","code":"not_found"}}`,
			want:   apierr.ErrUpstreamRefused,
		},
		{
			name:   "top-level code with string error stays upstream_refused",
			status: 404,
			body:   `{"code":"model_not_found","error":"not found"}`,
			want:   apierr.ErrUpstreamRefused,
		},
		{
			name:   "400 with model_not_found is not endpoint gone",
			status: 400,
			body:   `{"error":{"message":"bad model","type":"model_not_found","code":"model_not_found"}}`,
			want:   apierr.ErrInvalidRequest,
		},
		{
			name:   "403 with model_not_found is not endpoint gone",
			status: 403,
			body:   `{"error":{"message":"forbidden","type":"model_not_found","code":"model_not_found"}}`,
			want:   apierr.ErrUpstreamRefused,
		},
		{
			name:   "500 with model_not_found is not endpoint gone",
			status: 500,
			body:   `{"error":{"message":"internal","type":"model_not_found","code":"model_not_found"}}`,
			want:   apierr.ErrUpstream,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := apierr.SanitizedUpstreamError(tc.status, []byte(tc.body)); got != tc.want {
				t.Errorf("SanitizedUpstreamError(%d, %s) = %+v, want %+v", tc.status, tc.body, got, tc.want)
			}
		})
	}
}
