package keypool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"testing"
	"time"

	"morse/backend/internal/audio"
	"morse/backend/internal/chat"
	"morse/backend/internal/e2ee"
	"morse/backend/internal/health"
	"morse/backend/internal/media"
	"morse/backend/internal/speech"
	"morse/backend/internal/upstream"
	"morse/backend/internal/web"
)

func TestLoadAndPoolSeeded(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x9001, 0x9e3779b97f4a7c15))
	checkSeededLoad(t, rng)
	checkSeededPoolBreaker(t, rng)
	checkSeededWrappers(t)
}

func checkSeededLoad(t *testing.T, rng *rand.Rand) {
	t.Helper()
	badCases := []map[string]string{
		{"TEST_KEY": "ok", "TEST_KEY_0": "x"},
		{"TEST_KEY": "ok", "TEST_KEY_1": "x"},
		{"TEST_KEY": "ok", "TEST_KEY_02": "x"},
		{"TEST_KEY": "ok", fmt.Sprintf("TEST_KEY_%d", MaxSlots+1): "x"},
	}
	for _, env := range badCases {
		if _, err := Load(func(k string) string { return env[k] }, "TEST_KEY"); err == nil || errors.Is(err, ErrUnset) {
			t.Fatalf("Load(%v) err = %v, want non-ErrUnset validation error", env, err)
		}
	}
	s := Slot{Number: 1, EnvName: "TEST_KEY", Value: "s3cr3t"}
	if s.String() != "TEST_KEY" || s.GoString() != `keypool.Slot{Number:1, EnvName:"TEST_KEY"}` {
		t.Fatalf("Slot formatting = %q / %q", s.String(), s.GoString())
	}
	seedA := SeedFromPartition("m/a", fmt.Sprintf("p-%x", rng.Uint32()))
	seedB := SeedFromPartition("m/b", fmt.Sprintf("p-%x", rng.Uint32()))
	if seedA == seedB {
		t.Fatalf("SeedFromPartition collided")
	}
}

func checkSeededPoolBreaker(t *testing.T, rng *rand.Rand) {
	t.Helper()
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	slots := []Slot{
		{Number: 1, EnvName: "K", Value: "s1"},
		{Number: 2, EnvName: "K_2", Value: "s2"},
	}
	p := New("K", slots, WithMode(ModeActiveStandby), WithClock(func() time.Time { return now }))

	plan := p.order(Affinity{UsePool: true})
	if len(plan) != 2 || plan[0].slot.Number != 1 || plan[1].slot.Number != 2 {
		t.Fatalf("active-standby order = %+v", plan)
	}
	p.recordOutcome(plan[0], health.ClientError)
	p.recordOutcome(plan[0], health.UpstreamUnavailable)
	now = now.Add(time.Second)
	p.recordOutcome(plan[1], health.UpstreamUnavailable)

	fb := p.order(Affinity{UsePool: true})
	if len(fb) != 1 || !fb[0].fallback || fb[0].slot.Number != 1 {
		t.Fatalf("fallback order = %+v", fb)
	}
	now = now.Add(unavailableInitialBackoff + time.Second)
	probePlan := p.order(Affinity{UsePool: true})
	if len(probePlan) != 1 || probePlan[0].probeTag == 0 {
		t.Fatalf("probe order = %+v", probePlan)
	}
	p.recordOutcome(probePlan[0], health.UpstreamQuota)

	for range 16 {
		now = now.Add(time.Duration(rng.IntN(10)) * time.Second)
		got := p.order(Affinity{UsePool: true, HasSeed: true, Seed: SeedFromPartition("m/a", "p")})
		if len(got) == 0 {
			t.Fatal("order returned empty plan")
		}
	}
}

type stubChat struct {
	err  error
	emit bool
}

func (s *stubChat) Stream(_ context.Context, _ chat.Call, emit func(chat.Chunk) error) (chat.Usage, error) {
	if s.emit {
		if err := emit(chat.Chunk{}); err != nil {
			return chat.Usage{}, err
		}
	}
	return chat.Usage{}, s.err
}

func (s *stubChat) Complete(context.Context, chat.Call) (chat.Chunk, chat.Usage, error) {
	return chat.Chunk{}, chat.Usage{}, s.err
}

type seededStubVerbatim struct {
	err        error
	receiptErr error
	receipt    json.RawMessage
	relays     int
}

func (s *seededStubVerbatim) Attest(context.Context, string) (chat.Attestation, error) {
	return chat.Attestation{}, nil
}
func (s *seededStubVerbatim) Speaks() *chat.Scheme                         { return nil }
func (s *seededStubVerbatim) Check(*chat.Request) error                    { return nil }
func (s *seededStubVerbatim) SealPrompt(chat.E2EE, string) (string, error) { return "", nil }
func (s *seededStubVerbatim) OnBehalf() chat.Provider                      { return &stubChat{} }
func (s *seededStubVerbatim) Relay(_ context.Context, _ chat.Call, _ chat.E2EE, _ func(chat.Relayed) io.Writer) (chat.Replied, error) {
	s.relays++
	return chat.Replied{}, s.err
}
func (s *seededStubVerbatim) Receipt(context.Context, string) (json.RawMessage, error) {
	return s.receipt, s.receiptErr
}

type stubImages struct{ err error }

func (s *stubImages) Spec() media.ImageSpec                 { return media.ImageSpec{} }
func (s *stubImages) CheckImages(*media.ImageRequest) error { return nil }
func (s *stubImages) GenerateImages(context.Context, *media.ImageRequest) (media.Images, error) {
	return media.Images{}, s.err
}
func (s *stubImages) GenerateImagesUntil(context.Context, <-chan struct{}, *media.ImageRequest) (media.Images, error) {
	return media.Images{}, s.err
}
func (s *stubImages) FramesNeedConsent() bool { return true }

type stubSearch struct{ err error }

func (s *stubSearch) Search(context.Context, *web.SearchRequest) (web.Results, error) {
	return web.Results{}, s.err
}

type stubFetch struct{ err error }

func (s *stubFetch) Fetch(context.Context, *web.FetchRequest) (web.Page, error) {
	return web.Page{}, s.err
}

type stubTranscribe struct{ err error }

func (s *stubTranscribe) Transcribe(context.Context, *audio.Request) (audio.Transcript, error) {
	return audio.Transcript{}, s.err
}

type stubSpeak struct{ err error }

func (s *stubSpeak) Speak(context.Context, *speech.Request) (speech.Audio, error) {
	return speech.Audio{}, s.err
}

func checkSeededWrappers(t *testing.T) {
	t.Helper()
	slots := []Slot{{Number: 1, EnvName: "K", Value: "s1"}, {Number: 2, EnvName: "K_2", Value: "s2"}}
	p := New("K", slots)
	ctx := WithAffinity(context.Background(), Affinity{UsePool: true})

	pc := WrapChat(p, []chat.Provider{&stubChat{emit: true}, &stubChat{}})
	if _, err := pc.Stream(ctx, chat.Call{}, func(chat.Chunk) error { return errors.New("client gone") }); err == nil {
		t.Fatalf("expected emit error")
	}

	v1 := &seededStubVerbatim{err: upstream.Refused{Status: http.StatusTooManyRequests}, receiptErr: chat.ErrReceiptNotFound}
	v2 := &seededStubVerbatim{receipt: json.RawMessage(`{"ok":true}`)}
	pv := WrapVerbatim(p, []chat.VerbatimRoute{v1, v2})
	if _, err := pv.Relay(ctx, chat.Call{}, e2ee.Params{}, func(chat.Relayed) io.Writer { return io.Discard }); err != nil {
		t.Fatalf("Relay failover: %v", err)
	}
	if raw, err := pv.Receipt(ctx, "r1"); err != nil || string(raw) != `{"ok":true}` {
		t.Fatalf("Receipt = (%s, %v)", raw, err)
	}
	if !isReceiptMiss(upstream.Refused{Status: http.StatusNotFound}) {
		t.Fatalf("404 Refused should be receipt miss")
	}
	checkV21SentOnce(t, slots, ctx)

	pi := WrapImages(p, []media.ImageGenerator{&stubImages{err: upstream.Refused{Status: http.StatusTooManyRequests}}, &stubImages{}})
	if _, err := pi.GenerateImages(ctx, &media.ImageRequest{}); err != nil {
		t.Fatalf("WrapImages: %v", err)
	}
	ps := WrapSearch(p, []web.Searcher{&stubSearch{err: upstream.Refused{Status: http.StatusTooManyRequests}}, &stubSearch{}})
	if _, err := ps.Search(ctx, &web.SearchRequest{}); err != nil {
		t.Fatalf("WrapSearch: %v", err)
	}
	pf := WrapFetch(p, []web.Fetcher{&stubFetch{err: upstream.Refused{Status: http.StatusTooManyRequests}}, &stubFetch{}})
	if _, err := pf.Fetch(ctx, &web.FetchRequest{}); err != nil {
		t.Fatalf("WrapFetch: %v", err)
	}
	pt := WrapTranscriber(p, []audio.Transcriber{&stubTranscribe{err: upstream.Refused{Status: http.StatusTooManyRequests}}, &stubTranscribe{}})
	if _, err := pt.Transcribe(ctx, &audio.Request{}); err != nil {
		t.Fatalf("WrapTranscriber: %v", err)
	}
	pk := WrapSpeaker(p, []speech.Speaker{&stubSpeak{err: upstream.Refused{Status: http.StatusTooManyRequests}}, &stubSpeak{}})
	if _, err := pk.Speak(ctx, &speech.Request{}); err != nil {
		t.Fatalf("WrapSpeaker: %v", err)
	}
	checkWrapperGuards(t, p, pc, ctx)
}

// why: intent: the retired pool test's "no resend on v2.1" - a v2.1 sealed chat a key refused after it was sent goes to
// no other key, while one that never left still fails over.
func checkV21SentOnce(t *testing.T, slots []Slot, ctx context.Context) {
	t.Helper()
	headers := map[string]string{e2ee.HeaderVersion: e2ee.Version21, e2ee.HeaderAlgo: e2ee.AlgoV21, e2ee.HeaderClientKey: strings.Repeat("a", 64),
		e2ee.HeaderModelKey: strings.Repeat("b", 64), e2ee.HeaderNonce: strings.Repeat("c", 64), e2ee.HeaderTimestamp: "1796528103", e2ee.HeaderRequestKey: strings.Repeat("d", 248)}
	v21, sealed, err := e2ee.ParseHeaders(func(name string) string { return headers[name] })
	if err != nil || !sealed || !v21.IsV21() {
		t.Fatalf("ParseHeaders v2.1 = %v, %v, %v", v21.IsV21(), sealed, err)
	}
	for _, tc := range []struct {
		err  error
		next int
	}{{upstream.Refused{Status: http.StatusTooManyRequests}, 0}, {fmt.Errorf("%w: dial", upstream.ErrNotSent), 1}} {
		first, next := &seededStubVerbatim{err: tc.err}, &seededStubVerbatim{}
		_, _ = WrapVerbatim(New("K", slots), []chat.VerbatimRoute{first, next}).Relay(ctx, chat.Call{}, v21, func(chat.Relayed) io.Writer { return io.Discard })
		if first.relays != 1 || next.relays != tc.next {
			t.Fatalf("a v2.1 chat the first key refused with %v went to it %d times and the next %d, want 1 and %d", tc.err, first.relays, next.relays, tc.next)
		}
	}
}

func checkWrapperGuards(t *testing.T, p *Pool, pc chat.Provider, ctx context.Context) {
	t.Helper()
	if WrapChat(nil, nil) != nil || WrapVerbatim(nil, nil) != nil || WrapImages(nil, nil) != nil ||
		WrapSearch(nil, nil) != nil || WrapFetch(nil, nil) != nil || WrapTranscriber(nil, nil) != nil || WrapSpeaker(nil, nil) != nil {
		t.Fatalf("nil pool/empty slice wrap should return nil")
	}
	if _, err := pc.Stream(WithAffinity(ctx, Affinity{UsePool: false}), chat.Call{}, func(chat.Chunk) error { return nil }); err != nil {
		t.Fatalf("UsePool=false Stream: %v", err)
	}
	if p.attemptLimit(upstream.WithOneAttempt(ctx), 2) != 1 {
		t.Fatalf("OneAttempt limit != 1")
	}
	if p.canFailOver(ctx, health.UpstreamBusy, errors.New("x"), true, false, 0, 2) {
		t.Fatalf("began should not fail over")
	}
	if p.canFailOver(ctx, health.UpstreamBusy, chat.ErrSentOnce, false, false, 0, 2) {
		t.Fatalf("ErrSentOnce should not fail over")
	}
	if p.canFailOver(ctx, health.UpstreamBusy, errors.New("x"), false, true, 0, 2) {
		t.Fatalf("noResend should not fail over")
	}
}
