package ehbp_test

import (
	"bytes"
	"crypto/ecdh"
	crand "crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"testing"

	"morse/backend/internal/chat"
	"morse/backend/internal/e2ee/ehbp"
	"morse/backend/internal/e2ee/ehbp/ehbpclient"
)

func TestSeededEHBPHeadersAndUsageCodec(t *testing.T) {
	validKey := hex.EncodeToString(make([]byte, ehbp.KeyLen))
	getOf := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

	badHeaders := []struct {
		name string
		m    map[string]string
		want error
	}{
		{"missing", map[string]string{ehbp.HeaderModel: "m"}, ehbp.ErrHeaderMissing},
		{"bad_key", map[string]string{ehbp.HeaderEncapsulatedKey: "abcd", ehbp.HeaderModel: "m", ehbp.HeaderMaxOutput: "100"}, ehbp.ErrInvalidKey},
		{"bad_limit", map[string]string{ehbp.HeaderEncapsulatedKey: validKey, ehbp.HeaderModel: "m", ehbp.HeaderMaxOutput: "0"}, ehbp.ErrInvalidLimit},
	}
	for _, tc := range badHeaders {
		if _, sealed, err := ehbp.Scheme.Parse(getOf(tc.m)); !sealed || !errors.Is(err, tc.want) {
			t.Fatalf("%s: sealed=%v err=%v, want %v", tc.name, sealed, err, tc.want)
		}
	}
	got, sealed, err := ehbp.Scheme.Parse(getOf(map[string]string{
		ehbp.HeaderEncapsulatedKey: validKey,
		ehbp.HeaderModel:           "llama",
		ehbp.HeaderMaxOutput:       "256",
	}))
	if err != nil || !sealed || got.IsCiphertext([]byte(`"abc"`)) || !got.ConfirmsEncryption() || got.ModelKey() != nil {
		t.Fatalf("unexpected valid Parse result: %+v %v %v", got, sealed, err)
	}
	validXWingKey := hex.EncodeToString(make([]byte, ehbp.XWingEncLen))
	gotXWing, sealedXWing, err := ehbp.Scheme.Parse(getOf(map[string]string{
		ehbp.HeaderEncapsulatedKey: validXWingKey,
		ehbp.HeaderModel:           "llama",
		ehbp.HeaderMaxOutput:       "256",
	}))
	if err != nil || !sealedXWing {
		t.Fatalf("unexpected valid X-Wing Parse result: %+v %v %v", gotXWing, sealedXWing, err)
	}
	var forwarded string
	gotXWing.Forward(func(name, value string) {
		if name == ehbp.HeaderEncapsulatedKey {
			forwarded = value
		}
	})
	if forwarded != validXWingKey {
		t.Fatalf("forwarded X-Wing key len=%d, want %d", len(forwarded), len(validXWingKey))
	}
	for i, raw := range []string{
		"prompt=-1,completion=2",
		"prompt=abc,completion=2",
		"prompt=1,completion=xyz",
		"prompt=1,completion=2,cached_prompt_tokens=-1",
		"not-a-pair",
	} {
		if _, _, err := ehbp.ParseUsageMetrics(raw); !errors.Is(err, ehbp.ErrUsage) {
			t.Fatalf("usage case %d (%q): err = %v, want ErrUsage", i, raw, err)
		}
	}
}

func TestSeededEHBPFramesAndClientNonceRejection(t *testing.T) {
	if _, err := ehbp.ReadFrame(bytes.NewReader([]byte{0, 0, 0, 24, 1, 2}), 64); !errors.Is(err, ehbp.ErrTruncated) {
		t.Fatalf("truncated ReadFrame err = %v, want ErrTruncated", err)
	}
	if _, err := ehbp.ReadFrame(bytes.NewReader([]byte{0, 1}), 64); !errors.Is(err, ehbp.ErrTruncated) {
		t.Fatalf("short header ReadFrame err = %v, want ErrTruncated", err)
	}

	rng := rand.New(rand.NewPCG(4272, 11))
	for i := range 8 {
		srvKey, err := ecdh.X25519().GenerateKey(crand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		payload := make([]byte, 8+rng.IntN(32))
		for b := range payload {
			payload[b] = byte('a' + rng.IntN(26))
		}
		req, _, err := ehbpclient.SealRequest(srvKey.PublicKey().Bytes(), payload)
		if err != nil {
			t.Fatalf("seed %d: SealRequest: %v", i, err)
		}
		if _, err := req.Reply("not-a-nonce"); !errors.Is(err, ehbp.ErrNotApplied) {
			t.Fatalf("seed %d: Reply(bad nonce) err = %v, want ErrNotApplied", i, err)
		}
	}
}

// why: a sealed reply is relayed frame by frame verbatim, so every frame, an empty one included, must come back whole
// and in order, while only frames that carry ciphertext count as read.
func TestSeededEHBPFramesRelayEveryFrameWholeAndCountTheNonEmpty(t *testing.T) {
	const most = 256
	rng := rand.New(rand.NewPCG(4272, 12))
	for i := range 64 {
		var stream bytes.Buffer
		carrying := 0
		for range rng.IntN(8) {
			size := 0
			if rng.IntN(3) > 0 {
				size = ehbp.TagLen + rng.IntN(most-ehbp.TagLen+1)
				carrying++
			}
			stream.Write(binary.BigEndian.AppendUint32(nil, uint32(size)))
			body := make([]byte, size)
			_, _ = crand.Read(body)
			stream.Write(body)
		}
		want := bytes.Clone(stream.Bytes())
		var relayed []byte
		n, err := ehbp.Frames(&stream, most, func(frame []byte) error {
			relayed = append(relayed, frame...)
			return nil
		})
		if err != nil || n != carrying || !bytes.Equal(relayed, want) {
			t.Fatalf("seed %d: Frames read %d frames (%v), want %d, and relayed %d of %d bytes verbatim=%v", i, n, err, carrying, len(relayed), len(want), bytes.Equal(relayed, want))
		}
		bad := []int{1 + rng.IntN(ehbp.TagLen-1), most + 1 + rng.IntN(1<<20)}[rng.IntN(2)]
		if _, err := ehbp.ReadFrame(bytes.NewReader(binary.BigEndian.AppendUint32(nil, uint32(bad))), most); !errors.Is(err, chat.ErrUnsealedReply) {
			t.Fatalf("seed %d: a %d-byte frame gave %v, want an unsealed reply", i, bad, err)
		}
	}
}

func randomEncapsulatedKeyCase(rng *rand.Rand, lengths []int) (string, int) {
	const hexDigits = "0123456789abcdef"
	n := lengths[rng.IntN(len(lengths))]
	buf := make([]byte, n)
	for j := range buf {
		buf[j] = hexDigits[rng.IntN(len(hexDigits))]
	}
	mut := rng.IntN(4)
	if n > 0 && mut == 1 {
		buf[rng.IntN(n)] = byte("ABCDEF"[rng.IntN(6)])
	} else if n > 0 && mut == 2 {
		buf[rng.IntN(n)] = byte("gxyz! "[rng.IntN(6)])
	}
	return string(buf), mut
}

func checkEncapsulatedKeyCase(t *testing.T, idx int, key string, mut int) {
	t.Helper()
	wantValid := (len(key) == ehbp.KeyLen*2 || len(key) == ehbp.XWingEncLen*2) && isLowerHex(key)
	headers := map[string]string{
		ehbp.HeaderEncapsulatedKey: key,
		ehbp.HeaderModel:           "glm-5-3",
		ehbp.HeaderMaxOutput:       "128",
	}
	got, sealed, err := ehbp.Scheme.Parse(func(k string) string { return headers[k] })
	if !sealed {
		t.Fatalf("case %d: sealed=false", idx)
	}
	if key == "" {
		if !errors.Is(err, ehbp.ErrHeaderMissing) {
			t.Fatalf("case %d (empty key): err=%v, want ErrHeaderMissing", idx, err)
		}
		return
	}
	if !wantValid {
		if !errors.Is(err, ehbp.ErrInvalidKey) {
			t.Fatalf("case %d (len=%d, mut=%d): err=%v, want ErrInvalidKey", idx, len(key), mut, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("case %d (len=%d): rejected valid key: %v", idx, len(key), err)
	}
	var forwarded string
	got.Forward(func(name, value string) {
		if name == ehbp.HeaderEncapsulatedKey {
			forwarded = value
		}
	})
	if forwarded != key {
		t.Fatalf("case %d: forwarded %q != input %q", idx, forwarded, key)
	}
}

func TestSeededEHBPEncapsulatedKeyProperty(t *testing.T) {
	rng := rand.New(rand.NewPCG(4272, 21))
	lengths := []int{0, 1, 2, 32, 62, 63, 64, 65, 66, 128, 2238, 2239, 2240, 2241, 2242}
	for i := range 500 {
		key, mut := randomEncapsulatedKeyCase(rng, lengths)
		checkEncapsulatedKeyCase(t, i, key, mut)
	}
}

func isLowerHex(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
