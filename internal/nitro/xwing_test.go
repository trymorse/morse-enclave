package nitro

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/hf/nsm/request"
	"github.com/hf/nsm/response"

	"morse/backend/internal/nitro/verify"
	"morse/backend/internal/seal"
)

func TestASelfAttestsUserDataV2NamingItsXWingKeyAndAPeerReadsTheHash(t *testing.T) {
	id, err := seal.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	sess := &recordingSession{reply: response.Response{Attestation: &response.Attestation{Document: []byte("cose")}}}
	self := Self{Attester: NSM{open: func() (session, error) { return sess, nil }}, Identity: id, Environment: "prod"}
	if _, err := self.Attest(context.Background(), someSPKI(), nil); err != nil {
		t.Fatal(err)
	}
	want := verify.UserDataXWing("prod", id.PublicKey(), id.XWingPublicKey())
	if got := sess.sent[0].(*request.Attestation).UserData; !bytes.Equal(got, want) {
		t.Errorf("user_data %q, want %q", got, want)
	}
	doc, err := Self{Attester: Dev{}, Identity: id, Environment: "dev"}.Attest(context.Background(), someSPKI(), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := Dev{}.Peer(doc, verify.Expectation{Environment: "dev", Now: time.Now()})
	if hash := sha256.Sum256(id.XWingPublicKey()); err != nil || key.XWingSHA256 != hash || !bytes.Equal(key.PublicKey, id.PublicKey()) {
		t.Errorf("the peer reads %x %x, %v; want the X25519 key and the X-Wing hash %x", key.PublicKey, key.XWingSHA256, err, hash)
	}
}
