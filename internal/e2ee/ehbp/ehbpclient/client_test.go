package ehbpclient

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	crand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"os"
	"testing"

	"morse/backend/internal/e2ee/ehbp"
)

// Tinfoil's own vector of the reply key schedule (testdata/derive.json, from Tinfoil's EHBP test vectors).
func TestTinfoilsReplyKeySchedule(t *testing.T) {
	raw, err := os.ReadFile("testdata/derive.json")
	if err != nil {
		t.Fatal(err)
	}
	var derive struct{ ExportedSecret, RequestEnc, ResponseNonce, DerivedKey, DerivedNonceBase string }
	if err := json.Unmarshal(raw, &derive); err != nil {
		t.Fatal(err)
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	_, nbase, err := replyKeys(unhex(derive.ExportedSecret), unhex(derive.RequestEnc), unhex(derive.ResponseNonce))
	if err != nil || hex.EncodeToString(nbase) != derive.DerivedNonceBase {
		t.Fatalf("nonce base %x, err %v", nbase, err)
	}
}

func assertEHBPExchangeRoundTrip(t *testing.T, idx int, rng *rand.Rand, sk hpke.PrivateKey, pub []byte, wantEnc int, plain []byte) {
	t.Helper()
	req, wire, err := SealRequest(pub, plain)
	if err != nil || len(req.Encapsulated) != wantEnc {
		t.Fatalf("case %d: SealRequest err=%v encLen=%d want=%d", idx, err, len(req.Encapsulated), wantEnc)
	}
	kdf, aead := Suite()
	recipient, err := hpke.NewRecipient(req.Encapsulated, sk, kdf, aead, []byte(RequestInfo))
	if err != nil {
		t.Fatalf("case %d: NewRecipient: %v", idx, err)
	}
	var opened bytes.Buffer
	if _, err := ehbp.Frames(bytes.NewReader(wire), RequestChunk+ehbp.TagLen, func(f []byte) error {
		p, err := recipient.Open(nil, f[ehbp.FrameHeaderLen:])
		opened.Write(p)
		return err
	}); err != nil || !bytes.Equal(opened.Bytes(), plain) {
		t.Fatalf("case %d: opening request frames err=%v match=%v", idx, err, bytes.Equal(opened.Bytes(), plain))
	}
	secret, err := recipient.Export(ResponseLabel, 32)
	if err != nil {
		t.Fatalf("case %d: Export: %v", idx, err)
	}
	var nonce [ehbp.NonceLen]byte
	for j := range nonce {
		nonce[j] = byte(rng.UintN(256))
	}
	nonceHex := hex.EncodeToString(nonce[:])
	responder, err := NewOpener(secret, req.Encapsulated, nonceHex)
	if err != nil {
		t.Fatalf("case %d: responder NewOpener: %v", idx, err)
	}
	reply1, reply2 := []byte("data: first\n\n"), []byte("data: [DONE]\n\n")
	sealedReply := append(responder.Seal(reply1), responder.Seal(reply2)...)
	clientOpener, err := req.Reply(nonceHex)
	if err != nil {
		t.Fatalf("case %d: req.Reply: %v", idx, err)
	}
	gotReply, err := clientOpener.OpenAll(bytes.NewReader(sealedReply))
	if err != nil || !bytes.Equal(gotReply, append(bytes.Clone(reply1), reply2...)) {
		t.Fatalf("case %d: OpenAll err=%v", idx, err)
	}
}

func TestSeededSealRequestXWingAndX25519RoundTrip(t *testing.T) {
	rng := rand.New(rand.NewPCG(4272, 23))
	xwingSK, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	x25519Raw, err := ecdh.X25519().GenerateKey(crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x25519SK, err := hpke.NewDHKEMPrivateKey(x25519Raw)
	if err != nil {
		t.Fatal(err)
	}
	sizes := []int{1, 16, 255, RequestChunk - 1, RequestChunk, RequestChunk + 1, RequestChunk*2 + 17}
	for i := range 64 {
		plain := make([]byte, sizes[rng.IntN(len(sizes))])
		for j := range plain {
			plain[j] = byte(rng.UintN(256))
		}
		if i%2 == 0 {
			assertEHBPExchangeRoundTrip(t, i, rng, xwingSK, xwingSK.PublicKey().Bytes(), ehbp.XWingEncLen, plain)
		} else {
			assertEHBPExchangeRoundTrip(t, i, rng, x25519SK, x25519Raw.PublicKey().Bytes(), ehbp.KeyLen, plain)
		}
	}
}

func TestSealRequestRefusesInvalidXWingKeys(t *testing.T) {
	sk, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	valid := sk.PublicKey().Bytes()

	badPoly := bytes.Clone(valid)
	badPoly[0] = 0xff
	badPoly[1] |= 0x0f
	if _, _, err := SealRequest(badPoly, []byte("x")); err == nil {
		t.Fatal("accepted non-canonical ML-KEM-768 key")
	}

	lowOrder := bytes.Clone(valid)
	clear(lowOrder[mlkem.EncapsulationKeySize768:])
	if _, _, err := SealRequest(lowOrder, []byte("x")); err == nil {
		t.Fatal("accepted X-Wing key with low-order X25519 half")
	}

	if _, _, err := SealRequest(valid[:len(valid)-1], []byte("x")); err == nil {
		t.Fatal("accepted 1,215-byte key")
	}
}
