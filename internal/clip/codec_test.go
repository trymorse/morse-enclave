// test-kind: Seeded input run for a parser or codec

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

func TestRefTicketRoundTripAndCrossKindIsolation(t *testing.T) {
	t.Parallel()
	fleet, other := NewKey(), NewKey()
	tk, err := NewTicketKey(fleet, [EpochSize]byte{1, 2, 3, 4, 5, 6, 7, 8})
	if err != nil {
		t.Fatal(err)
	}
	tkEpoch, err := NewTicketKey(fleet, [EpochSize]byte{9, 9, 9, 9, 9, 9, 9, 9})
	if err != nil {
		t.Fatal(err)
	}
	tkFleet, err := NewTicketKey(other, [EpochSize]byte{1, 2, 3, 4, 5, 6, 7, 8})
	if err != nil {
		t.Fatal(err)
	}
	origin, err := ParseOrigin("ORIGIN", "https://inference.trymorse.ai")
	if err != nil {
		t.Fatal(err)
	}
	want := RefTicket{
		Key:       NewKey(),
		Ref:       "ref_1",
		Store:     "https://acct.r2.cloudflarestorage.com/clips/ref/img/abc?X-Amz-Signature=s",
		MediaType: "image/png",
		Deadline:  time.Unix(1792000000, 0),
	}
	rawURL := want.URL(origin, tk)
	tok := strings.TrimPrefix(rawURL, origin.String()+RefPath)
	got, err := ParseRefTicket(tk, tok)
	if err != nil || got != want {
		t.Fatalf("ParseRefTicket = %+v, %v; want %+v", got, err, want)
	}
	if _, err := ParseTicket(tk, tok); !errors.Is(err, ErrTicket) {
		t.Errorf("upload parser accepted ref ticket: %v, want ErrTicket", err)
	}
	upTok := strings.TrimPrefix((Ticket{Key: NewKey(), Clip: "v/1", Store: want.Store, Deadline: want.Deadline}).URL(origin, tk), origin.String()+UploadPath)
	if _, err := ParseRefTicket(tk, upTok); !errors.Is(err, ErrRefTicket) {
		t.Errorf("ref parser accepted upload ticket: %v, want ErrRefTicket", err)
	}
	seal := SealTicket{Upload: Ticket{Key: NewKey(), Clip: "v/1", Store: want.Store, Deadline: want.Deadline}, VendorID: "job_1"}
	sealTok := seal.Seal(tk)
	if got, err := ParseSealTicket(tk, sealTok); err != nil || got != seal {
		t.Errorf("ParseSealTicket = %+v, %v; want %+v", got, err, seal)
	}
	if _, err := ParseTicket(tk, sealTok); !errors.Is(err, ErrTicket) {
		t.Errorf("upload parser accepted seal ticket: %v, want ErrTicket", err)
	}
	if _, err := ParseRefTicket(tk, sealTok); !errors.Is(err, ErrRefTicket) {
		t.Errorf("ref parser accepted seal ticket: %v, want ErrRefTicket", err)
	}
	for _, notSeal := range []string{tok, upTok, SealTicket{Upload: seal.Upload}.Seal(tk), SealTicket{VendorID: "job_1"}.Seal(tk)} {
		if _, err := ParseSealTicket(tk, notSeal); !errors.Is(err, ErrSealTicket) {
			t.Errorf("seal parser on a ticket that seals nothing: %v, want ErrSealTicket", err)
		}
	}
	if _, err := ParseRefTicket(tkEpoch, tok); !errors.Is(err, ErrTicketEpoch) {
		t.Errorf("other epoch: %v, want ErrTicketEpoch", err)
	}
	if _, err := ParseRefTicket(tkFleet, tok); !errors.Is(err, ErrRefTicket) {
		t.Errorf("other fleet: %v, want ErrRefTicket", err)
	}
	for _, bad := range []RefTicket{
		{Key: NewKey(), Ref: "", Store: want.Store, MediaType: "image/png", Deadline: want.Deadline},
		{Key: NewKey(), Ref: "ref_1", Store: "", MediaType: "image/png", Deadline: want.Deadline},
		{Key: NewKey(), Ref: "ref_1", Store: want.Store, MediaType: "text/html", Deadline: want.Deadline},
		{Key: NewKey(), Ref: "ref_1", Store: want.Store, MediaType: "image/png", Deadline: time.Unix(0, 0)},
	} {
		badTok := strings.TrimPrefix(bad.URL(origin, tk), origin.String()+RefPath)
		if _, err := ParseRefTicket(tk, badTok); !errors.Is(err, ErrRefTicket) {
			t.Errorf("ParseRefTicket(bad %+v) = %v, want ErrRefTicket", bad, err)
		}
	}
}

func TestReceiverServeRefGuardsAndDecrypt(t *testing.T) {
	t.Parallel()
	fleet := NewKey()
	tk, err := NewTicketKey(fleet, [EpochSize]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	origin, err := ParseOrigin("ORIGIN", "https://inference.trymorse.ai")
	if err != nil {
		t.Fatal(err)
	}
	store, err := ParseStore("STORE", "https://acct.r2.cloudflarestorage.com/clips")
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewPCG(11253, 99))
	plain := make([]byte, SegmentSize+1234)
	for i := range plain {
		plain[i] = byte(rng.Uint32())
	}
	key := NewKey()
	sealedReader, err := Seal(key, "ref_multi", bytes.NewReader(plain), int64(len(plain)))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := io.ReadAll(sealedReader)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Unix(1792000000, 0)
	now := deadline.Add(-time.Minute)
	validTicket := RefTicket{Key: key, Ref: "ref_multi", Store: "https://acct.r2.cloudflarestorage.com/clips/ref/img/1?X-Amz-Signature=s", MediaType: "image/png", Deadline: deadline}
	tok := strings.TrimPrefix(validTicket.URL(origin, tk), origin.String()+RefPath)

	var storeHits int
	var storeMethod string
	storeStatus := http.StatusOK
	storeBody := sealed
	held := true
	var lastOutcome Outcome
	rc := &Receiver{
		Tickets: func() (*TicketKey, bool) { return tk, held },
		Store:   store,
		Client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			storeHits++
			storeMethod = r.Method
			return &http.Response{StatusCode: storeStatus, ContentLength: int64(len(storeBody)), Body: io.NopCloser(bytes.NewReader(storeBody))}, nil
		})},
		Most:     MaxClipBytes,
		Now:      func() time.Time { return now },
		Observe:  func(o Outcome) { lastOutcome = o },
		slots:    make(chan struct{}, 1),
		refSlots: make(chan struct{}, 1),
	}
	mux := http.NewServeMux()
	mux.HandleFunc(RefPattern, rc.ServeRef)

	assertServeRefOK(t, mux, tok, plain, &storeMethod)
	assertServeRefRefusals(t, mux, origin, tk, key, validTicket.Store, tok, deadline, &held, &now, &storeHits)
	assertServeRefStoreErrors(t, mux, tok, sealed, plain, &storeStatus, &storeBody, &lastOutcome)
}

func assertServeRefOK(t *testing.T, mux *http.ServeMux, tok string, plain []byte, storeMethod *string) {
	t.Helper()
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, RefPath+tok, nil))
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), plain) {
		t.Fatalf("GET = %d (%d bytes), want 200 (%d bytes)", rec.Code, rec.Body.Len(), len(plain))
	}
	if rec.Header().Get("Content-Type") != "image/png" || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("headers = %v", rec.Header())
	}
	headRec := httptest.NewRecorder()
	mux.ServeHTTP(headRec, httptest.NewRequest(http.MethodHead, RefPath+tok, nil))
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 || headRec.Header().Get("Content-Type") != "image/png" || *storeMethod != http.MethodGet {
		t.Errorf("HEAD = %d body=%d ct=%q storeMethod=%q, want 200 empty image/png via store GET", headRec.Code, headRec.Body.Len(), headRec.Header().Get("Content-Type"), *storeMethod)
	}
}

func assertServeRefRefusals(t *testing.T, mux *http.ServeMux, origin Origin, tk *TicketKey, key Key, validStore, tok string, deadline time.Time, held *bool, now *time.Time, storeHits *int) {
	t.Helper()
	beforeRefusals := *storeHits
	*held = false
	rPending := httptest.NewRecorder()
	mux.ServeHTTP(rPending, httptest.NewRequest(http.MethodGet, RefPath+tok, nil))
	if rPending.Code != http.StatusServiceUnavailable {
		t.Errorf("unsettled key = %d, want 503", rPending.Code)
	}
	*held = true

	offStoreTok := strings.TrimPrefix((RefTicket{Key: key, Ref: "ref_x", Store: "https://evil.example/clips/ref/1", MediaType: "image/png", Deadline: deadline}).URL(origin, tk), origin.String()+RefPath)
	upTok := strings.TrimPrefix((Ticket{Key: key, Clip: "v/1", Store: validStore, Deadline: deadline}).URL(origin, tk), origin.String()+UploadPath)
	for _, badTok := range []string{"bad", offStoreTok, upTok} {
		rBad := httptest.NewRecorder()
		mux.ServeHTTP(rBad, httptest.NewRequest(http.MethodGet, RefPath+badTok, nil))
		if rBad.Code != http.StatusNotFound {
			t.Errorf("bad/off-store/upload ticket = %d, want 404", rBad.Code)
		}
	}
	*now = deadline
	rExp := httptest.NewRecorder()
	mux.ServeHTTP(rExp, httptest.NewRequest(http.MethodGet, RefPath+tok, nil))
	if rExp.Code != http.StatusGone {
		t.Errorf("expired = %d, want 410", rExp.Code)
	}
	*now = deadline.Add(-time.Minute)
	if *storeHits != beforeRefusals {
		t.Errorf("refused requests hit store %d times, want 0", *storeHits-beforeRefusals)
	}
}

func assertServeRefStoreErrors(t *testing.T, mux *http.ServeMux, tok string, sealed, plain []byte, storeStatus *int, storeBody *[]byte, lastOutcome *Outcome) {
	t.Helper()
	*storeStatus = http.StatusNotFound
	rGone := httptest.NewRecorder()
	mux.ServeHTTP(rGone, httptest.NewRequest(http.MethodGet, RefPath+tok, nil))
	if rGone.Code != http.StatusNotFound {
		t.Errorf("deleted object = %d, want 404", rGone.Code)
	}
	*storeStatus = http.StatusOK
	*storeBody = append([]byte(nil), sealed...)
	(*storeBody)[SaltSize+10] ^= 0xff
	rCorrupt := httptest.NewRecorder()
	mux.ServeHTTP(rCorrupt, httptest.NewRequest(http.MethodGet, RefPath+tok, nil))
	if rCorrupt.Code != http.StatusBadGateway || *lastOutcome != StoreFailed {
		t.Errorf("corrupted first segment = %d (%s), want 502 store_failed", rCorrupt.Code, *lastOutcome)
	}
	*storeBody = append([]byte(nil), sealed...)
	(*storeBody)[len(*storeBody)-1] ^= 0xff
	rCorruptTail := httptest.NewRecorder()
	ended := func() (ended error) {
		defer func() { ended, _ = recover().(error) }()
		mux.ServeHTTP(rCorruptTail, httptest.NewRequest(http.MethodGet, RefPath+tok, nil))
		return nil
	}()
	if !errors.Is(ended, http.ErrAbortHandler) || rCorruptTail.Body.Len() >= len(plain) || *lastOutcome != StoreFailed {
		t.Errorf("corrupted tail segment ended with %v after %d bytes (%s), want the reply aborted, short and store_failed", ended, rCorruptTail.Body.Len(), *lastOutcome)
	}
}
