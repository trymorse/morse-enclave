package nitro

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"syscall"
	"testing"
	"unsafe"

	"github.com/fxamacker/cbor/v2"

	"morse/backend/internal/nitro/verify"
	"morse/backend/internal/seal"
)

type capturedNSM struct {
	req nsmAttestationRequest
}

func makeMockNSMDevice(t *testing.T, f *os.File, cap *capturedNSM, reply nsmResponse, errno syscall.Errno) *nsmDevice {
	t.Helper()
	return &nsmDevice{
		file: f,
		ioctl: func(_, req uintptr, msg *ioctlMessage) syscall.Errno {
			if req != nsmIoctlRequest() {
				t.Errorf("unexpected ioctl request %x", req)
			}
			if cap != nil {
				raw := unsafe.Slice(msg.request.Base, msg.request.Len)
				var decoded nsmRequest
				if err := cbor.Unmarshal(raw, &decoded); err != nil {
					t.Errorf("ioctl request is not valid CBOR: %v", err)
				}
				cap.req = decoded.Attestation
			}
			if errno != 0 {
				return errno
			}
			out, _ := cbor.Marshal(reply)
			dst := unsafe.Slice(msg.response.Base, msg.response.Len)
			copy(dst, out)
			msg.response.SetLen(len(out))
			return 0
		},
	}
}

func TestSeededNitroNSMRequestCBORAndKeyGuard(t *testing.T) {
	if _, _, err := Key(NSM{}, "0000000000000000000000000000000000000000000000000000000000000000"); err == nil {
		t.Fatal("Key accepted dev key on NSM enclave")
	}
	id, err := seal.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	failOpen := NSM{open: func() (session, error) { return nil, errors.New("no device") }}
	if _, err := failOpen.Attest(context.Background(), "prod", id.PublicKey(), nil, nil, nil); err == nil {
		t.Fatal("Attest succeeded on open error")
	}

	tmp, err := os.CreateTemp(t.TempDir(), "nsm")
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewPCG(4272, 31))
	for i := range 8 {
		checkSeededNSMRoundtrip(t, nsmRoundtrip{rng: rng, id: id, path: tmp.Name(), idx: i})
	}
}

type nsmRoundtrip struct {
	rng  *rand.Rand
	id   *seal.Identity
	path string
	idx  int
}

func checkSeededNSMRoundtrip(t *testing.T, rt nsmRoundtrip) {
	t.Helper()
	env := fmt.Sprintf("env-%d", rt.rng.IntN(1000))
	tlsSPKI := []byte(fmt.Sprintf("spki-%d", rt.rng.IntN(100000)))
	var xwingPub []byte
	wantUD := append([]byte("morse-proxy-hpke-v1|"+env+"|"), rt.id.PublicKey()...)
	if rt.idx%2 == 1 {
		xwingPub = rt.id.XWingPublicKey()
		xwingSum := sha256.Sum256(xwingPub)
		wantUD = append(append([]byte("morse-proxy-hpke-v2|"+env+"|"), rt.id.PublicKey()...), xwingSum[:]...)
	}
	var cap capturedNSM
	doc := []byte(fmt.Sprintf("doc-%d", rt.idx))
	nsm := NSM{open: func() (session, error) {
		f, _ := os.Open(rt.path)
		return makeMockNSMDevice(t, f, &cap, nsmResponse{Attestation: &nsmAttestationResponse{Document: doc}}, 0), nil
	}}
	self := Self{Attester: nsm, Identity: rt.id, Environment: env, PublishXWing: xwingPub != nil}
	got, err := self.Attest(context.Background(), tlsSPKI, nil)
	if err != nil || !bytes.Equal(got, doc) {
		t.Fatalf("seed %d: Attest = %q, %v", rt.idx, got, err)
	}
	if key := self.XWingPublicKey(); !bytes.Equal(key, xwingPub) {
		t.Fatalf("seed %d: the enclave offers a %d byte X-Wing key, want %d", rt.idx, len(key), len(xwingPub))
	}
	if !bytes.Equal(cap.req.UserData, wantUD) || !bytes.Equal(cap.req.PublicKey, tlsSPKI) || len(cap.req.Nonce) != 0 {
		t.Fatalf("seed %d: unexpected request %+v", rt.idx, cap.req)
	}
}

func TestSeededNitroNSMDeviceErrorPaths(t *testing.T) {
	id, err := seal.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	standInDoc := verify.StandIn{
		Environment:    "dev",
		PublicKey:      id.PublicKey(),
		XWingPublicKey: id.XWingPublicKey(),
		TLS:            []byte("tls-spki"),
	}.Document()
	wantXWingHash := sha256.Sum256(id.XWingPublicKey())
	if parsed, err := verify.ParseStandIn(standInDoc); err != nil || !bytes.Equal(parsed.PublicKey, id.PublicKey()) || parsed.XWingSHA256 != wantXWingHash || !bytes.Equal(parsed.TLS, []byte("tls-spki")) {
		t.Fatalf("ParseStandIn XWing = %+v, %v", parsed, err)
	}

	tmp, err := os.CreateTemp(t.TempDir(), "nsm")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		reply nsmResponse
		errno syscall.Errno
	}{
		{"nsm_error", nsmResponse{Error: "InvalidArgument"}, 0},
		{"empty_doc", nsmResponse{Attestation: &nsmAttestationResponse{}}, 0},
		{"ioctl_errno", nsmResponse{}, syscall.EIO},
	} {
		n := NSM{open: func() (session, error) {
			f, _ := os.Open(tmp.Name())
			return makeMockNSMDevice(t, f, nil, tc.reply, tc.errno), nil
		}}
		if _, err := n.Attest(context.Background(), "prod", id.PublicKey(), nil, nil, nil); err == nil {
			t.Fatalf("%s: Attest succeeded, want error", tc.name)
		}
	}

	dev := makeMockNSMDevice(t, tmp, nil, nsmResponse{}, 0)
	if _, err := dev.Send(nsmAttestationRequest{UserData: make([]byte, nsmMaxRequestSize+1)}); err == nil {
		t.Fatal("Send accepted oversized request")
	}
	overRes := &nsmDevice{file: tmp, ioctl: func(_, _ uintptr, msg *ioctlMessage) syscall.Errno {
		msg.response.SetLen(nsmMaxResponseSize + 1)
		return 0
	}}
	if _, err := overRes.Send(nsmAttestationRequest{}); err == nil {
		t.Fatal("Send accepted oversized response")
	}
	badCBOR := &nsmDevice{file: tmp, ioctl: func(_, _ uintptr, msg *ioctlMessage) syscall.Errno {
		dst := unsafe.Slice(msg.response.Base, msg.response.Len)
		dst[0] = 0xff
		msg.response.SetLen(1)
		return 0
	}}
	if _, err := badCBOR.Send(nsmAttestationRequest{}); err == nil {
		t.Fatal("Send accepted invalid CBOR")
	}
	if err := dev.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := dev.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := dev.Send(nsmAttestationRequest{}); err == nil {
		t.Fatal("Send on closed session succeeded")
	}
}
