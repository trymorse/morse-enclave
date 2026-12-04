package e2ee_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"morse/backend/internal/e2ee"
	"morse/backend/internal/jcs"
)

// why: the approved plan for moving Phala chats to E2EE 2.1 requires each sealer to reproduce Phala's v2.1 test
// vectors byte for byte (private-ai-gateway spec/e2ee-v2-test-vectors.md). Every value here is copied from them.

const (
	vectorField      = `50a61409b1ddd0325e9b16b700e719e9772c07000b1bd7786e907c653d20495d0606060606060606060606067c3f905a1e58cb237be461eb622de6935599cbae71e1e1`
	vectorBody       = `{"model":"demo-model","temperature":0.7,"messages":[{"role":"user","content":"50a61409b1ddd0325e9b16b700e719e9772c07000b1bd7786e907c653d20495d0606060606060606060606067c3f905a1e58cb237be461eb622de6935599cbae71e1e1"}]}`
	vectorRequestKey = `13be4feaeaf204c7fd3358fc9c00721881d174278128227ec674f37f7fe97b6d080808080808080808080808d4c43624763b8e0079b38271adfa9fae2e78243bb0fa918cd95421605c3b82b5bd7ac017cda0e8ac1c9836d409013e2369dd90e254dbbe44006ff09d098c5f212ff666088c3724c5c51b43e51576c633`
)

func fill(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }

func vectorKey(t *testing.T, seed byte) *ecdh.PrivateKey {
	t.Helper()
	key, err := ecdh.X25519().NewPrivateKey(fill(seed, 32))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestA21RequestReproducesPhalasVectorByteForByte(t *testing.T) {
	nonce := make([]byte, 32)
	for i := range nonce {
		nonce[i] = byte(i)
	}
	// why: the random bytes in the order a 2.1 request draws them: nonce, request secret, then each ciphertext's
	// ephemeral key and AES-GCM nonce, the request key's last.
	random := bytes.NewReader(bytes.Join([][]byte{nonce, fill(0x0a, 32), fill(0x05, 32), fill(0x06, 12), fill(0x07, 32), fill(0x08, 12)}, nil))
	v, err := e2ee.NewV21(random, vectorKey(t, 0x04), vectorKey(t, 0x03).PublicKey(), "demo-model", 1750000000)
	if err != nil {
		t.Fatal(err)
	}
	field, err := v.SealContent(0, "hello")
	if err != nil || field != vectorField {
		t.Fatalf("messages.0.content sealed to %s, %v, want Phala's %s", field, err, vectorField)
	}
	if err := v.BindBody([]byte(vectorBody)); err != nil {
		t.Fatal(err)
	}
	headers := map[string]string{}
	v.Forward(func(name, value string) { headers[name] = value })
	for name, want := range map[string]string{
		e2ee.HeaderRequestKey: vectorRequestKey,
		e2ee.HeaderVersion:    "2.1",
		e2ee.HeaderNonce:      "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		e2ee.HeaderTimestamp:  "1750000000",
		e2ee.HeaderClientKey:  "ac01b2209e86354fb853237b5de0f4fab13c7fcbf433a61c019369617fecf10b",
		e2ee.HeaderModelKey:   "5dfedd3b6bd47f6fa28ee15d969d5bb0ea53774d488bdaf9df1c6e0124b3ef22",
	} {
		if headers[name] != want {
			t.Errorf("%s is %s, want %s", name, headers[name], want)
		}
	}
	canonical, err := jcs.CanonicalizeRFC8785([]byte(vectorBody))
	const want = `{"messages":[{"content":"50a61409b1ddd0325e9b16b700e719e9772c07000b1bd7786e907c653d20495d0606060606060606060606067c3f905a1e58cb237be461eb622de6935599cbae71e1e1","role":"user"}],"model":"demo-model","temperature":0.7}`
	if err != nil || string(canonical) != want {
		t.Errorf("the body canonicalizes to %s, %v, want %s", canonical, err, want)
	}
}

// why: the e2ee_mac covers a reply object as it came (spec/e2ee-v2.md §10.6), and a decoder that repairs bad text or
// keeps one of two repeated keys would accept bytes Phala never signed. The MAC is made over U+FFFD alone.
func TestA21ReplyMACRefusesTextADecoderWouldRepairOrResolve(t *testing.T) {
	random := bytes.NewReader(bytes.Join([][]byte{fill(0x01, 32), fill(0x0a, 32)}, nil))
	v, err := e2ee.NewV21(random, vectorKey(t, 0x04), vectorKey(t, 0x03).PublicKey(), "demo-model", 1750000000)
	if err != nil {
		t.Fatal(err)
	}
	key, err := hkdf.Key(sha256.New, fill(0x0a, 32), nil, "aci.e2ee.v2.1.response-mac", sha256.Size)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("{\"id\":\"\ufffd\"}"))
	object := func(id string) []byte {
		return []byte(`{"id":"` + id + `","e2ee_mac":"` + hex.EncodeToString(mac.Sum(nil)) + `"}`)
	}
	if err := v.CheckMAC(object("\ufffd")); err != nil {
		t.Fatalf("the object as signed: %v", err)
	}
	for name, id := range map[string]string{"an unpaired surrogate": `\ud800`, "a byte that is not UTF-8": "\xff", "a repeated id whose last value is the signed one": "x\",\"id\":\"\ufffd"} {
		if err := v.CheckMAC(object(id)); err == nil {
			t.Errorf("%s passed the MAC made over U+FFFD", name)
		}
	}
}
