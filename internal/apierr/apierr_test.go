package apierr_test

import (
	"net/http/httptest"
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
