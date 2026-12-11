package e2ee_test

import (
	"crypto/ecdh"
	crand "crypto/rand"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"

	"morse/backend/internal/e2ee"
)

func TestSeededE2EEHeaderParsingAndRejections(t *testing.T) {
	p256Client, err := ecdh.P256().GenerateKey(crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x25519Client, err := ecdh.X25519().GenerateKey(crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e2ee.NewParams(p256Client, x25519Client.PublicKey(), 1700000000); err == nil {
		t.Fatal("NewParams accepted P256 key, want error")
	}
	badHex := `"` + strings.Repeat("a", e2ee.X25519.MinCiphertextHex()-1) + `z"`
	if e2ee.X25519.IsCiphertext([]byte(badHex)) {
		t.Fatal("IsCiphertext accepted non-hex character")
	}

	validKey := hex.EncodeToString(x25519Client.PublicKey().Bytes())
	secpKey := "04" + strings.Repeat("ab", 64)
	validNonce := strings.Repeat("ab", 32)
	baseHeaders := func() map[string]string {
		return map[string]string{
			e2ee.HeaderVersion:   e2ee.Version,
			e2ee.HeaderClientKey: validKey,
			e2ee.HeaderModelKey:  validKey,
			e2ee.HeaderNonce:     validNonce,
			e2ee.HeaderTimestamp: "1700000000",
		}
	}
	getOf := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

	secp := baseHeaders()
	secp[e2ee.HeaderClientKey] = secpKey
	secp[e2ee.HeaderModelKey] = secpKey
	p, sealed, err := e2ee.ParseHeaders(getOf(secp))
	if err != nil || !sealed {
		t.Fatalf("secp256k1 ParseHeaders = %v, %v", sealed, err)
	}
	if _, err := p.ClientX25519(); err == nil {
		t.Fatal("secp256k1 ClientX25519 succeeded, want error")
	}
	if _, err := e2ee.Seal(x25519Client.PublicKey(), p.RequestAAD("m", 0), []byte("hi")); err == nil {
		t.Fatal("Seal accepted non-X25519 suite AAD")
	}
	if _, err := e2ee.Open(x25519Client, p.RequestAAD("m", 0), "deadbeef"); err == nil {
		t.Fatal("Open accepted non-X25519 suite AAD")
	}

	cases := []struct {
		name   string
		mutate func(map[string]string)
		want   error
	}{
		{"legacy", func(m map[string]string) { m[e2ee.HeaderLegacy] = "ecdsa" }, e2ee.ErrLegacy},
		{"missing", func(m map[string]string) { delete(m, e2ee.HeaderNonce) }, e2ee.ErrHeaderMissing},
		{"bad_hex_key", func(m map[string]string) { m[e2ee.HeaderModelKey] = "zzzz" }, e2ee.ErrInvalidKey},
		{"wrong_len_key", func(m map[string]string) { m[e2ee.HeaderModelKey] = "abcd" }, e2ee.ErrInvalidKey},
		{"mismatched_client_suite", func(m map[string]string) { m[e2ee.HeaderClientKey] = secpKey }, e2ee.ErrInvalidKey},
		{"bad_nonce", func(m map[string]string) { m[e2ee.HeaderNonce] = "short" }, e2ee.ErrInvalidNonce},
		{"bad_ts", func(m map[string]string) { m[e2ee.HeaderTimestamp] = "nope" }, e2ee.ErrInvalidTimestamp},
	}
	for _, tc := range cases {
		m := baseHeaders()
		tc.mutate(m)
		if _, _, err := e2ee.ParseHeaders(getOf(m)); !errors.Is(err, tc.want) {
			t.Fatalf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
}

func checkE2EERoundtrip(t *testing.T, rng *rand.Rand, x25519Client *ecdh.PrivateKey, i int) {
	t.Helper()
	getOf := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	modelKey, err := ecdh.X25519().GenerateKey(crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ts := int64(1700000000 + rng.IntN(100000))
	params, err := e2ee.NewParams(x25519Client, modelKey.PublicKey(), ts)
	if err != nil {
		t.Fatalf("seed %d: NewParams: %v", i, err)
	}
	m := map[string]string{
		e2ee.HeaderVersion:   params.Version(),
		e2ee.HeaderClientKey: hex.EncodeToString(x25519Client.PublicKey().Bytes()),
		e2ee.HeaderModelKey:  hex.EncodeToString(modelKey.PublicKey().Bytes()),
		e2ee.HeaderNonce:     params.Nonce(),
		e2ee.HeaderTimestamp: strconv.FormatInt(ts, 10),
	}
	parsed, ok, err := e2ee.ParseHeaders(getOf(m))
	if err != nil || !ok || parsed.Timestamp() != ts {
		t.Fatalf("seed %d: ParseHeaders = %+v %v %v", i, parsed, ok, err)
	}
	msg := make([]byte, 1+rng.IntN(48))
	for b := range msg {
		msg[b] = byte('a' + rng.IntN(26))
	}
	aad := parsed.RequestAAD("m", 0)
	ct, err := e2ee.Seal(modelKey.PublicKey(), aad, msg)
	if err != nil {
		t.Fatalf("seed %d: Seal: %v", i, err)
	}
	if opened, err := e2ee.Open(modelKey, aad, ct); err != nil || string(opened) != string(msg) {
		t.Fatalf("seed %d: Open = %q err=%v, want %q", i, opened, err, msg)
	}
	tamperedBytes, err := hex.DecodeString(ct)
	if err != nil {
		t.Fatalf("seed %d: decode ciphertext: %v", i, err)
	}
	tamperedBytes[len(tamperedBytes)-1] ^= 0xff
	if _, err := e2ee.Open(modelKey, aad, hex.EncodeToString(tamperedBytes)); err == nil {
		t.Fatalf("seed %d: Open accepted tampered tag at valid length", i)
	}
	if _, err := e2ee.Open(modelKey, parsed.RequestAAD("other-model", 0), ct); err == nil {
		t.Fatalf("seed %d: Open accepted wrong AAD at valid length", i)
	}
}

func TestSeededE2EESealAndOpenRoundtrip(t *testing.T) {
	rng := rand.New(rand.NewPCG(4272, 10))
	x25519Client, err := ecdh.X25519().GenerateKey(crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 16 {
		checkE2EERoundtrip(t, rng, x25519Client, i)
	}
}
