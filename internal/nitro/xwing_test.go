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
	self := Self{Attester: NSM{open: func() (session, error) { return sess, nil }}, Identity: id, Environment: "prod", PublishXWing: true}
	if _, err := self.Attest(context.Background(), someSPKI(), nil); err != nil {
		t.Fatal(err)
	}
	want := verify.UserDataXWing("prod", id.PublicKey(), id.XWingPublicKey())
	if got := sess.sent[0].(*request.Attestation).UserData; !bytes.Equal(got, want) {
		t.Errorf("user_data %q, want %q", got, want)
	}
	doc, err := Self{Attester: Dev{}, Identity: id, Environment: "dev", PublishXWing: true}.Attest(context.Background(), someSPKI(), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := Dev{}.Peer(doc, verify.Expectation{Environment: "dev", Now: time.Now()})
	if hash := sha256.Sum256(id.XWingPublicKey()); err != nil || key.XWingSHA256 != hash || !bytes.Equal(key.PublicKey, id.PublicKey()) {
		t.Errorf("the peer reads %x %x, %v; want the X25519 key and the X-Wing hash %x", key.PublicKey, key.XWingSHA256, err, hash)
	}
}

// why: bug fix: server 2026.12.7 attested version 2, which the released website, doors and watcher refused.
func TestASelfAttestsUserDataV1AndOffersNoXWingKeyUntilToldToPublishIt(t *testing.T) {
	id, err := seal.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	sess := &recordingSession{reply: response.Response{Attestation: &response.Attestation{Document: []byte("cose")}}}
	self := Self{Attester: NSM{open: func() (session, error) { return sess, nil }}, Identity: id, Environment: "prod"}
	if _, err := self.Attest(context.Background(), someSPKI(), nil); err != nil {
		t.Fatal(err)
	}
	want := append([]byte("morse-proxy-hpke-v1|prod|"), id.PublicKey()...)
	if got := sess.sent[0].(*request.Attestation).UserData; !bytes.Equal(got, want) {
		t.Errorf("user_data %q, want %q", got, want)
	}
	if key := self.XWingPublicKey(); key != nil {
		t.Errorf("a door's answer would carry a %d byte X-Wing key, which an older peer's door refuses", len(key))
	}
}
