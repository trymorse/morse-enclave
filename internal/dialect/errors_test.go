package dialect_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"morse/backend/internal/apierr"
	"morse/backend/internal/dialect"
	"morse/backend/internal/dialect/messages"
)

var marked = dialect.Dialect{
	Decode: func([]byte, func(string) bool) (dialect.Decoded, error) { return dialect.Decoded{}, nil },
	Envelope: func(e apierr.Error) []byte {
		return []byte(`{"type":"error","code":"` + e.Code + `","param":"` + e.Param + `"}`)
	},
}

func TestARefusalInTheDialectsEnvelopeStillSaysAResendCannotFixIt(t *testing.T) {
	rec := httptest.NewRecorder()
	apierr.WriteError(marked.Errors(rec), apierr.Invalid(http.StatusUnauthorized, "invalid_api_key", "Incorrect API key provided."))
	if got := rec.Header().Get(apierr.HeaderShouldRetry); got != "false" || rec.Code != http.StatusUnauthorized {
		t.Errorf("%s = %q with status %d, want false with 401", apierr.HeaderShouldRetry, got, rec.Code)
	}
	if got, want := rec.Body.String(), `{"type":"error","code":"invalid_api_key","param":""}`; got != want {
		t.Errorf("body = %s, want %s", got, want)
	}
}

func TestMessagesDialectPreservesShortfallThroughParseEnvelope(t *testing.T) {
	avail := int64(50_000)
	t.Run("visible available", func(t *testing.T) {
		assertMessagesShortfall(t, &apierr.BalanceShortfall{RequiredMicros: 310_000, AvailableMicros: &avail}, true)
	})
	t.Run("hidden available", func(t *testing.T) {
		assertMessagesShortfall(t, &apierr.BalanceShortfall{RequiredMicros: 310_000}, false)
	})
}

func assertMessagesShortfall(t *testing.T, shortfall *apierr.BalanceShortfall, wantAvail bool) {
	t.Helper()
	rec := httptest.NewRecorder()
	e := apierr.Unfunded("Shortfall test.")
	e.Shortfall = shortfall
	apierr.WriteError(messages.Dialect.Errors(rec), e)
	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("status = %d, want 402", rec.Code)
	}
	var decoded struct {
		Type  string         `json:"type"`
		Error map[string]any `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal %q: %v", rec.Body.String(), err)
	}
	if decoded.Type != "error" || decoded.Error["type"] != "billing_error" {
		t.Fatalf("decoded = %+v", decoded)
	}
	assertJSONFloat(t, decoded.Error, "required_micros", 310_000)
	assertJSONFloat(t, decoded.Error, "required_usd", 0.31)
	assertShortfallAvailable(t, decoded.Error, wantAvail, rec.Body.String())
}

func assertShortfallAvailable(t *testing.T, errObj map[string]any, wantAvail bool, body string) {
	t.Helper()
	_, hasAvailMicros := errObj["available_micros"]
	_, hasAvailUSD := errObj["available_usd"]
	if hasAvailMicros != wantAvail || hasAvailUSD != wantAvail {
		t.Fatalf("available presence = (%t, %t), want %t; body = %s", hasAvailMicros, hasAvailUSD, wantAvail, body)
	}
	if !wantAvail {
		return
	}
	assertJSONFloat(t, errObj, "available_micros", 50_000)
	assertJSONFloat(t, errObj, "available_usd", 0.05)
}

func assertJSONFloat(t *testing.T, obj map[string]any, key string, want float64) {
	t.Helper()
	got, ok := obj[key].(float64)
	if !ok || got != want {
		t.Errorf("%s = %v, want %v", key, obj[key], want)
	}
}
