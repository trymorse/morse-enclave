package e2ee

import (
	"crypto/ecdh"
	"encoding/hex"
	"strings"
	"testing"
)

const (
	recordedModel      = "demo-model"
	recordedNonce      = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	recordedTimestamp  = int64(1750000000)
	recordedResponseID = "chatcmpl-123"
	recordedPublicKey  = "5dfedd3b6bd47f6fa28ee15d969d5bb0ea53774d488bdaf9df1c6e0124b3ef22"
	vectorSeedHex      = "0303030303030303030303030303030303030303030303030303030303030303"
	recordedRequestAAD = `{"algo":"x25519-aes-256-gcm-hkdf-sha256","field":"messages.0.content","model":"demo-model","nonce":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f","purpose":"aci.e2ee.request.v2","ts":1750000000}`
	recordedReplyAAD   = `{"algo":"x25519-aes-256-gcm-hkdf-sha256","field":"choices.0.message.content","id":"chatcmpl-123","model":"demo-model","nonce":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f","purpose":"aci.e2ee.response.v2","ts":1750000000}`
)

var (
	recordedParams         = Params{suite: X25519, nonce: recordedNonce, ts: recordedTimestamp}
	recordedMessageContent = ResponseField{Choice: 0, Part: "message", Name: "content"}
)

func TestRecordedPhalaV2AADBytesAndKeyDerivationMatchVectors(t *testing.T) {
	if got := string(recordedParams.RequestAAD(recordedModel, 0).Bytes()); got != recordedRequestAAD {
		t.Errorf("request AAD\n%s\nwant\n%s", got, recordedRequestAAD)
	}
	if got := string(recordedParams.ResponseAAD(recordedModel, recordedResponseID, recordedMessageContent).Bytes()); got != recordedReplyAAD {
		t.Errorf("response AAD\n%s\nwant\n%s", got, recordedReplyAAD)
	}
	if got := string(recordedParams.RequestAAD("vendor/<m>&co\u2028", 0).Bytes()); !strings.Contains(got, `"vendor/<m>&co`+"\u2028"+`"`) {
		t.Errorf("AAD escaped the model: %s", got)
	}
	seed, err := hex.DecodeString(vectorSeedHex)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(key.PublicKey().Bytes()); got != recordedPublicKey {
		t.Errorf("public key %s, want %s", got, recordedPublicKey)
	}
}
