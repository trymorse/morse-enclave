// test-kind: Recorded data and cross-app parity checks

package morseusage

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

type mldsa65UsageVector struct {
	SeedHex           string          `json:"seed_hex"`
	UsagePublicKeyB64 string          `json:"usage_public_key_b64url"`
	RequestHex        string          `json:"request_hex"`
	ReplyHex          string          `json:"reply_hex"`
	Model             string          `json:"model"`
	RequestSHA256     string          `json:"request_sha256"`
	ResponseSHA256    string          `json:"response_sha256"`
	PromptTokens      int             `json:"prompt_tokens"`
	CompletionTokens  int             `json:"completion_tokens"`
	CachedTokens      int             `json:"cached_tokens"`
	MaxCompletion     int             `json:"max_completion"`
	UsageHeaderV2     string          `json:"usage_header_v2"`
	HostReceiptV2     json.RawMessage `json:"host_receipt_v2"`
}

func decode32(t *testing.T, h string) [sha256.Size]byte {
	t.Helper()
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != sha256.Size {
		t.Fatalf("decode32(%q): err=%v len=%d", h, err, len(b))
	}
	return [sha256.Size]byte(b)
}

func loadMLDSA65UsageFixture(t *testing.T) (mldsa65UsageVector, []byte, *mldsa.PrivateKey, []byte, Bounds, ReceiptBounds) {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors_mldsa65.json")
	if err != nil {
		t.Fatalf("read vectors_mldsa65.json: %v", err)
	}
	var v mldsa65UsageVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	seed, err := hex.DecodeString(v.SeedHex)
	if err != nil {
		t.Fatalf("seed hex: %v", err)
	}
	mlPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	mlPub := mlPriv.PublicKey().Bytes()
	if got := base64.RawURLEncoding.EncodeToString(mlPub); got != v.UsagePublicKeyB64 {
		t.Fatalf("usage_public_key_b64url mismatch")
	}
	bounds := Bounds{
		Exchange: Exchange{
			Request: decode32(t, v.RequestHex),
			Reply:   decode32(t, v.ReplyHex),
			Model:   v.Model,
		},
		MaxCompletion: v.MaxCompletion,
	}
	rBounds := ReceiptBounds{
		Bounds:         bounds,
		RequestSHA256:  decode32(t, v.RequestSHA256),
		ResponseSHA256: decode32(t, v.ResponseSHA256),
		Ending:         Finished,
	}
	return v, seed, mlPriv, mlPub, bounds, rBounds
}

func TestMLDSA65GoldenVectors(t *testing.T) {
	v, _, mlPriv, mlPub, bounds, rBounds := loadMLDSA65UsageFixture(t)
	stmt, err := Verify(v.UsageHeaderV2, mlPub, bounds)
	if err != nil {
		t.Fatalf("Verify v2 usage: %v", err)
	}
	if stmt.Prompt != v.PromptTokens || stmt.Completion != v.CompletionTokens || stmt.Cached != v.CachedTokens || stmt.Ending != Finished {
		t.Fatalf("unexpected statement: %+v", stmt)
	}
	rcpt, rStmt, err := VerifyReceipt(v.HostReceiptV2, mlPub, rBounds)
	if err != nil || rcpt.Model != v.Model || rStmt != stmt {
		t.Fatalf("VerifyReceipt v2: err=%v rcpt=%+v stmt=%+v", err, rcpt, rStmt)
	}
	signedUsage, err := stmt.SignMLDSA65(mlPriv)
	if err != nil {
		t.Fatalf("SignMLDSA65: %v", err)
	}
	if _, err := Verify(signedUsage, mlPub, bounds); err != nil {
		t.Fatalf("Verify SignMLDSA65 round-trip: %v", err)
	}
	signedRcpt, err := rcpt.SignMLDSA65(mlPriv, signedUsage)
	if err != nil {
		t.Fatalf("Receipt.SignMLDSA65: %v", err)
	}
	signedRcptJSON, _ := json.Marshal(signedRcpt)
	if _, _, err := VerifyReceipt(signedRcptJSON, mlPub, rBounds); err != nil {
		t.Fatalf("VerifyReceipt SignMLDSA65 round-trip: %v", err)
	}
}

func flipLastChar(s string) string {
	b := []byte(s)
	if b[len(b)-1] == 'A' {
		b[len(b)-1] = 'B'
	} else {
		b[len(b)-1] = 'A'
	}
	return string(b)
}

func assertUsageVersionMatrix(t *testing.T, v1Usage, v2Usage string, edPub, mlPub []byte, bounds Bounds) {
	t.Helper()
	usageCases := []struct {
		name  string
		ver   int
		valid bool
		val   string
	}{
		{"v1-valid", 1, true, v1Usage},
		{"v1-bad-sig", 1, false, flipLastChar(v1Usage)},
		{"v2-valid", 2, true, v2Usage},
		{"v2-bad-sig", 2, false, flipLastChar(v2Usage)},
		{"v2-padded-b64url", 2, false, v2Usage + "="},
		{"v2-tampered-count", 2, false, strings.Replace(v2Usage, "prompt=120", "prompt=121", 1)},
	}
	keys := []struct {
		name string
		ver  int
		key  []byte
	}{
		{"ed25519", 1, edPub},
		{"mldsa65", 2, mlPub},
		{"bad-len", 0, []byte{1, 2, 3}},
	}
	for _, uc := range usageCases {
		for _, k := range keys {
			wantOK := uc.valid && uc.ver == k.ver
			_, err := Verify(uc.val, k.key, bounds)
			if wantOK && err != nil {
				t.Errorf("usage=%s key=%s: unexpected err %v", uc.name, k.name, err)
			}
			if !wantOK && err == nil {
				t.Errorf("usage=%s key=%s: expected rejection, got nil", uc.name, k.name)
			}
		}
	}
}

func TestMLDSA65BoundedCrossVersion(t *testing.T) {
	v, seed, _, mlPub, bounds, rBounds := loadMLDSA65UsageFixture(t)
	stmt, err := Verify(v.UsageHeaderV2, mlPub, bounds)
	if err != nil {
		t.Fatalf("Verify v2 usage: %v", err)
	}
	rcpt, _, err := VerifyReceipt(v.HostReceiptV2, mlPub, rBounds)
	if err != nil {
		t.Fatalf("VerifyReceipt v2: %v", err)
	}
	edPriv := ed25519.NewKeyFromSeed(seed)
	edPub, ok := edPriv.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatalf("expected ed25519.PublicKey")
	}
	v1Usage := stmt.Sign(edPriv)
	v1Rcpt, _ := json.Marshal(rcpt.Sign(edPriv, v1Usage))
	assertUsageVersionMatrix(t, v1Usage, v.UsageHeaderV2, edPub, mlPub, bounds)
	if _, _, err := VerifyReceipt(v.HostReceiptV2, edPub, rBounds); !errors.Is(err, ErrReceiptKey) {
		t.Fatalf("v2 host receipt with Ed25519 key: err=%v, want ErrReceiptKey", err)
	}
	if _, _, err := VerifyReceipt(v1Rcpt, mlPub, rBounds); !errors.Is(err, ErrReceiptKey) {
		t.Fatalf("v1 host receipt with ML-DSA-65 key: err=%v, want ErrReceiptKey", err)
	}
}
