package near

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"

	"filippo.io/edwards25519"
)

// why: RFC 8032 test 1 and NEAR's testdata/vector.py pin the same seed, X25519 key conversion, v2 libsodium ciphertext, and v3 AAD bytes across server, web, and core.
const (
	recordedSeed           = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
	recordedPublicKey      = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	recordedX25519Pub      = "d85e07ec22b0ad881537c2f44d662d1a143cf830c57aca4305d85c7a90f6b62e"
	recordedOtherPublicKey = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
	recordedPlaintext      = "near e2ee v2 known answer"
	recordedSealed         = "76c49873392c7f0bd4cbc02f585cab0b05656046c20686c517db3806c199c440" +
		"000102030405060708090a0b0c0d0e0f1011121314151617" +
		"a59e295dd48c2b3eb690b2a8a5e5f1f74c6dfada995e09288e7353689c9dfb0bf0533a109a9ec2decd"
	recordedV3ReplyPublic = "66be7e332c7a453332bd9d0a7f7db055f5c5ef1a06ada66d98b39fb6810c473a"
	recordedV3AAD         = "6e65617261692d653265652d726571756573742d76330266be7e332c7a453332bd9d0a7f7db055f5c5ef1a06ada66d98b39fb6810c473a006d657373616765735b5d2e636f6e74656e74"
	recordedV3Plaintext   = "E2EE v3: private prompt"
	recordedV3Sealed      = "5dfedd3b6bd47f6fa28ee15d969d5bb0ea53774d488bdaf9df1c6e0124b3ef22" +
		"000102030405060708090a0b0c0d0e0f1011121314151617" +
		"952f1029d9facf0669005cd32fc9f3682f65e17b55d57abc02aeccf35eaabf4b8efe9979121175"
)

func recordedKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	seed, err := hex.DecodeString(recordedSeed)
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func TestRecordedNearLibsodiumVectorAndKeyConversion(t *testing.T) {
	key := recordedKey(t)
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok || hex.EncodeToString(pub) != recordedPublicKey {
		t.Fatalf("public key %x, want %s", pub, recordedPublicKey)
	}
	point, err := new(edwards25519.Point).SetBytes(pub)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(point.BytesMontgomery()); got != recordedX25519Pub {
		t.Fatalf("x25519 pub %s, want %s", got, recordedX25519Pub)
	}
	if got, err := Open(key, recordedSealed); err != nil || string(got) != recordedPlaintext {
		t.Fatalf("Open(vectorSealed) = %q, %v; want %q", got, err, recordedPlaintext)
	}
	flipped := []byte(recordedSealed)
	flipped[len(flipped)-1] ^= 1
	for name, sealed := range map[string]string{
		"tag flipped":          string(flipped),
		"one byte short":       recordedSealed[:MinCiphertextHex-2],
		"not hex":              strings.Repeat("zz", MinCiphertextHex/2),
		"nonce from elsewhere": recordedSealed[:64] + strings.Repeat("ff", 24) + recordedSealed[112:],
	} {
		if got, err := Open(key, sealed); err == nil {
			t.Errorf("%s: Open = %q, want error", name, got)
		}
	}
}

func TestRecordedNearV3AADAndSealedVector(t *testing.T) {
	replyPub, err := hex.DecodeString(recordedV3ReplyPublic)
	if err != nil {
		t.Fatal(err)
	}
	wantAAD, err := hex.DecodeString(recordedV3AAD)
	if err != nil {
		t.Fatal(err)
	}
	if got := requestAAD(replyPub, LabelContent); !bytes.Equal(got, wantAAD) {
		t.Fatalf("requestAAD = %x, want %x", got, wantAAD)
	}
	got, err := open(recordedKey(t), recordedV3Sealed, wantAAD)
	if err != nil || string(got) != recordedV3Plaintext {
		t.Fatalf("open(v3Sealed) = %q, %v; want %q", got, err, recordedV3Plaintext)
	}
	other, _ := hex.DecodeString(recordedOtherPublicKey)
	for name, aad := range map[string][]byte{
		"no aad":        nil,
		"another label": requestAAD(replyPub, LabelToolName),
		"another key":   requestAAD(other, LabelContent),
	} {
		if got, err := open(recordedKey(t), recordedV3Sealed, aad); err == nil {
			t.Errorf("%s: open = %q, want error", name, got)
		}
	}
}
