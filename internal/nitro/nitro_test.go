package nitro

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"morse/backend/internal/seal"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/fxamacker/cbor/v2"

	"morse/backend/internal/nitro/verify"
)

type recordingSession struct {
	sent   []nsmAttestationRequest
	reply  nsmResponse
	err    error
	closed bool
}

func (s *recordingSession) Send(r nsmAttestationRequest) (nsmResponse, error) {
	s.sent = append(s.sent, r)
	return s.reply, s.err
}

func (s *recordingSession) Close() error {
	s.closed = true
	return nil
}

func somePublicKey() []byte {
	key := make([]byte, 32)
	rand.Read(key)
	return key
}

func someSPKI() []byte {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		panic(err)
	}
	return spki
}

func TestTheDocumentRequestCarriesTheEnvironmentTheHPKEKeyAndTheEnclavesOwnTLSSPKIAndNoCallerBytes(t *testing.T) {
	key, spki := somePublicKey(), someSPKI()
	sess := &recordingSession{reply: nsmResponse{Attestation: &nsmAttestationResponse{Document: []byte("cose")}}}
	doc, err := NSM{open: func() (session, error) { return sess, nil }}.Attest(context.Background(), "prod", key, nil, spki, nil)
	if err != nil || string(doc) != "cose" {
		t.Fatalf("document %q, %v", doc, err)
	}
	if len(sess.sent) != 1 || !sess.closed {
		t.Fatalf("%d requests sent, closed %t", len(sess.sent), sess.closed)
	}
	req := sess.sent[0]
	want := append([]byte("morse-proxy-hpke-v1|prod|"), key...)
	if !bytes.Equal(req.UserData, want) {
		t.Errorf("user_data %q, want %q", req.UserData, want)
	}
	if !bytes.Equal(req.PublicKey, spki) {
		t.Errorf("public_key %x, want the enclave's TLS SPKI %x", req.PublicKey, spki)
	}
	if req.Nonce != nil {
		t.Errorf("the request carries nonce %x; the document must hold nothing a caller chose", req.Nonce)
	}
}

func TestAModuleErrorOrAnEmptyReplyIsAnError(t *testing.T) {
	for name, sess := range map[string]*recordingSession{
		"module error": {reply: nsmResponse{Error: "InvalidArgument"}},
		"no document":  {reply: nsmResponse{Attestation: &nsmAttestationResponse{}}},
		"no field":     {reply: nsmResponse{}},
		"send failed":  {err: errors.New("ioctl")},
	} {
		_, err := NSM{open: func() (session, error) { return sess, nil }}.Attest(context.Background(), "dev", somePublicKey(), nil, someSPKI(), nil)
		if err == nil || !strings.HasPrefix(err.Error(), "nitro: ") {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err := NSM{open: func() (session, error) { return nil, errors.New("no device") }}.Attest(context.Background(), "dev", somePublicKey(), nil, someSPKI(), nil)
	if err == nil {
		t.Error("an unopenable module attested")
	}
}

func TestTheStandInNamesItselfAndCarriesBothKeysForADevClient(t *testing.T) {
	key, spki := somePublicKey(), someSPKI()
	doc, err := Dev{}.Attest(context.Background(), "dev", key, nil, spki, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(doc, []byte(`{"object":"proxy_attestation_stand_in","warning":"not an AWS Nitro attestation`)) {
		t.Errorf("stand-in %s does not announce itself first", doc)
	}
	standIn, err := verify.ParseStandIn(doc)
	if err != nil || standIn.Environment != "dev" || !bytes.Equal(standIn.PublicKey, key) || !bytes.Equal(standIn.TLS, spki) || time.Since(standIn.IssuedAt) > time.Minute {
		t.Errorf("parsed %+v %v", standIn, err)
	}
}

func TestOffAnEnclaveTheAttesterIsTheStandIn(t *testing.T) {
	if _, err := os.Stat(devicePath); err == nil {
		t.Skip("this machine has /dev/nsm")
	}
	if _, ok := Open().(Dev); !ok {
		t.Errorf("Open() is %T, want Dev", Open())
	}
}

func TestTheDevKeyFixesTheKeyOffAnEnclaveAndIsRefusedOnOne(t *testing.T) {
	devKey := strings.Repeat("a1", 32)
	a, aTasks, err := Key(Dev{}, devKey)
	if err != nil {
		t.Fatal(err)
	}
	b, bTasks, _ := Key(Dev{}, devKey)
	if !bytes.Equal(a.PublicKey(), b.PublicKey()) {
		t.Error("one dev key gave two keys")
	}
	if aTasks.Epoch() != bTasks.Epoch() {
		t.Errorf("one dev key gave task epochs %x and %x; tasks adopted before a dev restart would strand", aTasks.Epoch(), bTasks.Epoch())
	}
	fresh, freshTasks, _ := Key(Dev{}, "")
	if bytes.Equal(fresh.PublicKey(), a.PublicKey()) {
		t.Error("no dev key gave the dev key's key")
	}
	if freshTasks.Epoch() == aTasks.Epoch() {
		t.Error("no dev key gave the dev key's task epoch")
	}
	_, againTasks, _ := Key(Dev{}, "")
	if againTasks.Epoch() == freshTasks.Epoch() {
		t.Error("two boots without a dev key share a task epoch")
	}
	if seal.KeyID(freshTasks.Epoch()) == fresh.KeyID() || seal.KeyID(aTasks.Epoch()) == a.KeyID() {
		t.Error("a task epoch is the worker's HPKE key id")
	}
	if _, _, err := Key(NSM{}, devKey); err == nil || !strings.Contains(err.Error(), "PROXY_HPKE_DEV_KEY") {
		t.Errorf("a dev key on an enclave: %v, want a refusal naming the variable", err)
	}
	if _, _, err := Key(Dev{}, "abc"); err == nil {
		t.Error("a short dev key was taken")
	}
}

func TestNSMDeviceEncodesAttestationOverTheLinuxIoctlAndDecodesTheDocument(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	wantFD := f.Fd()
	key, spki := somePublicKey(), someSPKI()
	wantUserData := verify.UserData("prod", key)
	wantNonce := []byte("origin-nonce-bytes")
	wantDoc := []byte("real-cose-sign1-document")

	var gotReq uintptr
	var gotFD uintptr
	var wire map[string]map[string]any
	dev := &nsmDevice{
		file: f,
		ioctl: func(fd, req uintptr, msg *ioctlMessage) syscall.Errno {
			gotFD = fd
			gotReq = req
			rawReq := unsafe.Slice(msg.request.Base, msg.request.Len)
			if err := cbor.Unmarshal(rawReq, &wire); err != nil {
				t.Errorf("unmarshal request CBOR: %v", err)
				return syscall.EINVAL
			}
			reply, err := cbor.Marshal(map[string]any{
				"Attestation": map[string]any{"document": wantDoc},
			})
			if err != nil {
				t.Errorf("marshal reply CBOR: %v", err)
				return syscall.EIO
			}
			out := unsafe.Slice(msg.response.Base, msg.response.Len)
			n := copy(out, reply)
			msg.response.SetLen(n)
			return 0
		},
	}

	doc, err := NSM{open: func() (session, error) { return dev, nil }}.Attest(context.Background(), "prod", key, nil, spki, wantNonce)
	if err != nil {
		t.Fatalf("Attest: %v", err)
	}
	if !bytes.Equal(doc, wantDoc) {
		t.Errorf("document %q, want %q", doc, wantDoc)
	}
	if gotFD != wantFD {
		t.Errorf("ioctl fd %d, want %d", gotFD, wantFD)
	}
	if unsafe.Sizeof(ioctlMessage{}) == 32 && gotReq != 0xC0200A00 {
		t.Errorf("ioctl request %#x, want 0xc0200a00 (_IOWR(0x0A, 0, 32))", gotReq)
	}
	att, ok := wire["Attestation"]
	if !ok {
		t.Fatalf("wire request %#v missing Attestation key", wire)
	}
	if got, _ := att["user_data"].([]byte); !bytes.Equal(got, wantUserData) {
		t.Errorf("wire user_data %x, want %x", got, wantUserData)
	}
	if got, _ := att["public_key"].([]byte); !bytes.Equal(got, spki) {
		t.Errorf("wire public_key %x, want %x", got, spki)
	}
	if got, _ := att["nonce"].([]byte); !bytes.Equal(got, wantNonce) {
		t.Errorf("wire nonce %x, want %x", got, wantNonce)
	}
	if dev.file != nil {
		t.Error("device file was not closed after Attest")
	}
}

func TestNSMDeviceRejectsIoctlAndFramingErrors(t *testing.T) {
	openDev := func(t *testing.T, fn func(fd, req uintptr, msg *ioctlMessage) syscall.Errno) *nsmDevice {
		t.Helper()
		f, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return &nsmDevice{file: f, ioctl: fn}
	}

	t.Run("ioctl errno", func(t *testing.T) {
		dev := openDev(t, func(_, _ uintptr, _ *ioctlMessage) syscall.Errno { return syscall.EINVAL })
		_, err := dev.Send(nsmAttestationRequest{UserData: []byte("u")})
		if !errors.Is(err, syscall.EINVAL) {
			t.Errorf("err %v, want EINVAL", err)
		}
	})

	t.Run("cbor module error", func(t *testing.T) {
		dev := openDev(t, func(_, _ uintptr, msg *ioctlMessage) syscall.Errno {
			reply, _ := cbor.Marshal(map[string]any{"Error": "InvalidArgument"})
			out := unsafe.Slice(msg.response.Base, msg.response.Len)
			msg.response.SetLen(copy(out, reply))
			return 0
		})
		res, err := dev.Send(nsmAttestationRequest{UserData: []byte("u")})
		if err != nil || res.Error != "InvalidArgument" {
			t.Errorf("res %+v, err %v; want Error=InvalidArgument", res, err)
		}
	})

	t.Run("response length exceeds buffer", func(t *testing.T) {
		dev := openDev(t, func(_, _ uintptr, msg *ioctlMessage) syscall.Errno {
			msg.response.SetLen(nsmMaxResponseSize + 1)
			return 0
		})
		if _, err := dev.Send(nsmAttestationRequest{UserData: []byte("u")}); err == nil {
			t.Error("oversized response length succeeded")
		}
	})

	t.Run("malformed cbor response", func(t *testing.T) {
		dev := openDev(t, func(_, _ uintptr, msg *ioctlMessage) syscall.Errno {
			out := unsafe.Slice(msg.response.Base, msg.response.Len)
			msg.response.SetLen(copy(out, []byte{0xff}))
			return 0
		})
		if _, err := dev.Send(nsmAttestationRequest{UserData: []byte("u")}); err == nil {
			t.Error("malformed CBOR response succeeded")
		}
	})

	t.Run("oversized request", func(t *testing.T) {
		called := false
		dev := openDev(t, func(_, _ uintptr, _ *ioctlMessage) syscall.Errno {
			called = true
			return 0
		})
		if _, err := dev.Send(nsmAttestationRequest{UserData: make([]byte, nsmMaxRequestSize+1)}); err == nil {
			t.Error("oversized request succeeded")
		}
		if called {
			t.Error("ioctl was called for an oversized request")
		}
	})

	t.Run("closed session", func(t *testing.T) {
		dev := openDev(t, func(_, _ uintptr, _ *ioctlMessage) syscall.Errno { return 0 })
		if err := dev.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := dev.Send(nsmAttestationRequest{UserData: []byte("u")}); err == nil {
			t.Error("Send on closed session succeeded")
		}
	})
}
