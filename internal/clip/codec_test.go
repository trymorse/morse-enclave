package clip

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSeededClipCodecAndTicketRoundTripsAndRejections(t *testing.T) {
	t.Log("intent: clip sealing, opening, sizing, key parsing, and upload tickets round-trip arbitrary payloads and refuse corruption, truncation, wrong keys, and malformed addresses")
	rng := rand.New(rand.NewPCG(0x636c6970, 0x73656564))

	lengths := []int{0, 1, 17, SegmentSize - 1, SegmentSize, SegmentSize + 1, 2*SegmentSize + 37}
	for range 8 {
		lengths = append(lengths, rng.IntN(2*SegmentSize+500))
	}

	for _, n := range lengths {
		assertClipRoundTrip(t, rng, n)
	}

	assertClipCodecErrors(t)
	assertSeededTicketsAndStores(t, rng)
}

func assertClipRoundTrip(t *testing.T, rng *rand.Rand, n int) {
	t.Helper()
	key := NewKey()
	encoded := key.Encode()
	parsed, err := ParseKey(encoded)
	if err != nil || parsed != key {
		t.Fatalf("ParseKey(%q) = %v, want %x", encoded, err, key)
	}
	plain := make([]byte, n)
	for i := range plain {
		plain[i] = byte(rng.Uint32())
	}
	clipID := "clip-" + encoded[:8]
	sealedReader, err := Seal(key, clipID, bytes.NewReader(plain), int64(n))
	if err != nil {
		t.Fatalf("Seal(%d): %v", n, err)
	}
	sealed, err := io.ReadAll(sealedReader)
	if err != nil {
		t.Fatalf("ReadAll(Seal(%d)): %v", n, err)
	}
	wantSealed := SealedSize(int64(n))
	if int64(len(sealed)) != wantSealed {
		t.Fatalf("sealed len %d, want SealedSize(%d)=%d", len(sealed), n, wantSealed)
	}
	if gotPlain, err := PlainSize(wantSealed); err != nil || gotPlain != int64(n) {
		t.Fatalf("PlainSize(%d) = %d, %v; want %d", wantSealed, gotPlain, err, n)
	}
	opened, err := Open(key, clipID, bytes.NewReader(sealed))
	if err != nil {
		t.Fatalf("Open(%d): %v", n, err)
	}
	got, err := io.ReadAll(opened)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("round-trip(%d): err=%v equal=%v", n, err, bytes.Equal(got, plain))
	}
	assertTamperRejected(t, rng, key, clipID, sealed, n)
}

func assertTamperRejected(t *testing.T, rng *rand.Rand, key Key, clipID string, sealed []byte, plainLen int) {
	t.Helper()
	if _, err := Open(NewKey(), clipID, bytes.NewReader(sealed)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong key: %v, want ErrInvalid", err)
	}
	if _, err := Open(key, clipID+"-other", bytes.NewReader(sealed)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong clip id: %v, want ErrInvalid", err)
	}
	flipped := bytes.Clone(sealed)
	flipped[rng.IntN(len(flipped))] ^= 0x01
	if r, err := Open(key, clipID, bytes.NewReader(flipped)); err == nil {
		if _, err = io.ReadAll(r); !errors.Is(err, ErrInvalid) {
			t.Fatalf("bit flip on len %d: %v, want ErrInvalid", plainLen, err)
		}
	}
	if plainLen <= SegmentSize {
		return
	}
	truncated := sealed[:SaltSize+segmentOnWire]
	r, err := Open(key, clipID, bytes.NewReader(truncated))
	if err == nil {
		_, err = io.ReadAll(r)
	}
	if !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrTruncated) {
		t.Fatalf("segment truncation: %v", err)
	}
}

func assertClipCodecErrors(t *testing.T) {
	t.Helper()
	key := NewKey()
	for _, bad := range []string{"", "not-base64!", base64.RawURLEncoding.EncodeToString(make([]byte, KeySize-1))} {
		if _, err := ParseKey(bad); !errors.Is(err, ErrKey) {
			t.Errorf("ParseKey(%q) = %v, want ErrKey", bad, err)
		}
	}
	for _, badSize := range []int64{-1, 0, SaltSize, SaltSize + TagSize - 1, SaltSize + segmentOnWire + 1} {
		if _, err := PlainSize(badSize); !errors.Is(err, ErrInvalid) {
			t.Errorf("PlainSize(%d) = %v, want ErrInvalid", badSize, err)
		}
	}
	assertClipSealAndOpenErrors(t, key)
}

func assertClipSealAndOpenErrors(t *testing.T, key Key) {
	t.Helper()
	if _, err := Seal(key, "c", bytes.NewReader(nil), -1); !errors.Is(err, ErrLength) {
		t.Errorf("Seal(-1) = %v, want ErrLength", err)
	}
	for _, tc := range []struct {
		name string
		data string
		size int64
	}{
		{"short plain", "abc", 5},
		{"long plain", "abcdef", 3},
	} {
		r, err := Seal(key, "c", strings.NewReader(tc.data), tc.size)
		if err == nil {
			_, err = io.ReadAll(r)
		}
		if !errors.Is(err, ErrLength) {
			t.Errorf("%s: %v, want ErrLength", tc.name, err)
		}
	}
	for _, n := range []int{SaltSize - 1, SaltSize, SaltSize + TagSize - 1} {
		if _, err := Open(key, "c", bytes.NewReader(make([]byte, n))); !errors.Is(err, ErrTruncated) {
			t.Errorf("Open(len=%d) = %v, want ErrTruncated", n, err)
		}
	}
}

func assertSeededTicketsAndStores(t *testing.T, rng *rand.Rand) {
	t.Helper()
	var fleet, otherFleet [KeySize]byte
	var epoch, otherEpoch [EpochSize]byte
	for i := range fleet {
		fleet[i] = byte(rng.Uint32())
		otherFleet[i] = byte(rng.Uint32())
	}
	for i := range epoch {
		epoch[i] = byte(rng.Uint32())
		otherEpoch[i] = epoch[i] ^ 0xff
	}
	tk, err := NewTicketKey(fleet, epoch)
	if err != nil {
		t.Fatal(err)
	}
	tkEpoch, err := NewTicketKey(fleet, otherEpoch)
	if err != nil {
		t.Fatal(err)
	}
	tkFleet, err := NewTicketKey(otherFleet, epoch)
	if err != nil {
		t.Fatal(err)
	}
	origin, err := ParseOrigin("ORIGIN", "https://inference.trymorse.ai/")
	if err != nil || origin.String() != "https://inference.trymorse.ai" {
		t.Fatalf("ParseOrigin: %v %q", err, origin.String())
	}
	store, err := ParseStore("STORE", "https://acct.r2.cloudflarestorage.com/clips/")
	if err != nil {
		t.Fatalf("ParseStore: %v", err)
	}
	want := Ticket{
		Key:      NewKey(),
		Clip:     "v/clip-1",
		Store:    "https://acct.r2.cloudflarestorage.com/clips/v/clip-1?X-Amz-Signature=abc",
		Deadline: time.Unix(1792000000, 0),
	}
	if !store.Holds(want.Store) {
		t.Fatalf("Store.Holds(%q) = false", want.Store)
	}
	rawURL := want.URL(origin, tk)
	tok := strings.TrimPrefix(rawURL, origin.String()+UploadPath)
	got, err := ParseTicket(tk, tok)
	if err != nil || got != want {
		t.Fatalf("ParseTicket = %+v, %v; want %+v", got, err, want)
	}
	if _, err := ParseTicket(tkEpoch, tok); !errors.Is(err, ErrTicketEpoch) {
		t.Errorf("other epoch: %v, want ErrTicketEpoch", err)
	}
	if _, err := ParseTicket(tkFleet, tok); !errors.Is(err, ErrTicket) {
		t.Errorf("other fleet: %v, want ErrTicket", err)
	}
	assertBadTicketsOriginsAndStores(t, tk, origin, store, want)
	assertReceiveEdgeRefusals(t, tk, want, store)
}

func assertBadTicketsOriginsAndStores(t *testing.T, tk *TicketKey, origin Origin, store Store, want Ticket) {
	t.Helper()
	for _, bad := range []string{"", strings.Repeat("a", maxTicket+1), "!!!", base64.RawURLEncoding.EncodeToString([]byte{2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})} {
		if _, err := ParseTicket(tk, bad); !errors.Is(err, ErrTicket) {
			t.Errorf("ParseTicket(bad len=%d) = %v, want ErrTicket", len(bad), err)
		}
	}
	for _, badOrigin := range []string{"http://inference.trymorse.ai", "https://", "https://u@inference.trymorse.ai", "https://inference.trymorse.ai/p", "https://inference.trymorse.ai?a=1", "https://inference.trymorse.ai#x"} {
		if _, err := ParseOrigin("ORIGIN", badOrigin); err == nil {
			t.Errorf("ParseOrigin(%q) succeeded", badOrigin)
		}
	}
	for _, badStore := range []string{"http://acct.r2.cloudflarestorage.com/clips", "https://", "https://u@acct.r2.cloudflarestorage.com/clips", "https://acct.r2.cloudflarestorage.com/clips?a=1", "https://acct.r2.cloudflarestorage.com/clips#x"} {
		if _, err := ParseStore("STORE", badStore); err == nil {
			t.Errorf("ParseStore(%q) succeeded", badStore)
		}
	}
	for _, outside := range []string{"http://acct.r2.cloudflarestorage.com/clips/v/1", "https://other.example/clips/v/1", "https://acct.r2.cloudflarestorage.com/clips/", "https://acct.r2.cloudflarestorage.com/clips/../other/1", "https://acct.r2.cloudflarestorage.com/clips/v/1#f"} {
		if store.Holds(outside) {
			t.Errorf("Store.Holds(%q) = true, want false", outside)
		}
	}
	badPayload := Ticket{Key: NewKey(), Clip: "", Store: want.Store, Deadline: want.Deadline}
	badTok := strings.TrimPrefix(badPayload.URL(origin, tk), origin.String()+UploadPath)
	if _, err := ParseTicket(tk, badTok); !errors.Is(err, ErrTicket) {
		t.Errorf("ParseTicket(empty clip) = %v, want ErrTicket", err)
	}
}

func assertReceiveEdgeRefusals(t *testing.T, tk *TicketKey, want Ticket, store Store) {
	t.Helper()
	origin, err := ParseOrigin("ORIGIN", "https://inference.trymorse.ai")
	if err != nil {
		t.Fatal(err)
	}
	tok := strings.TrimPrefix(want.URL(origin, tk), origin.String()+UploadPath)
	var outcomes []Outcome
	rc := &Receiver{
		Tickets: func() (*TicketKey, bool) { return tk, true },
		Store:   store,
		Client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(""))}, nil
		})},
		Most:    10,
		Now:     func() time.Time { return want.Deadline.Add(-time.Minute) },
		Observe: func(o Outcome) { outcomes = append(outcomes, o) },
		slots:   make(chan struct{}, 1),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("PUT "+UploadPath+"{ticket}", rc.ServeHTTP)
	reqNoLen := httptest.NewRequest(http.MethodPut, UploadPath+tok, strings.NewReader("abc"))
	reqNoLen.ContentLength = -1
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, reqNoLen)
	if rec.Code != http.StatusLengthRequired {
		t.Errorf("no content-length = %d, want 411", rec.Code)
	}
	reqBig := httptest.NewRequest(http.MethodPut, UploadPath+tok, strings.NewReader(strings.Repeat("x", 20)))
	reqBig.ContentLength = 20
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, reqBig)
	if rec2.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized upload = %d, want 413", rec2.Code)
	}
	rc.slots <- struct{}{}
	r2 := httptest.NewRequest(http.MethodPut, UploadPath+tok, strings.NewReader("ok"))
	r2.ContentLength = 2
	recBusy := httptest.NewRecorder()
	mux.ServeHTTP(recBusy, r2)
	<-rc.slots
	if recBusy.Code != http.StatusServiceUnavailable {
		t.Errorf("busy upload = %d, want 503", recBusy.Code)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
