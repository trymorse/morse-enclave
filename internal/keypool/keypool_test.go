package keypool

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"morse/backend/internal/affinity"
	"morse/backend/internal/apierr"
	"morse/backend/internal/audio"
	"morse/backend/internal/chat"
	"morse/backend/internal/e2ee"
	"morse/backend/internal/health"
	"morse/backend/internal/media"
	"morse/backend/internal/openaicompat"
	"morse/backend/internal/speech"
	"morse/backend/internal/upstream"
	"morse/backend/internal/web"
)

func TestLoadAcceptsNumberedSlotsWithGapsAndRejectsInvalidOrDuplicateKeys(t *testing.T) {
	t.Run("valid with gap", func(t *testing.T) {
		env := map[string]string{
			"LYBER_API_KEY":    "secret-1",
			"LYBER_API_KEY_3":  "secret-3",
			"LYBER_API_KEY_16": "secret-16",
		}
		slots, err := Load(func(k string) string { return env[k] }, "LYBER_API_KEY")
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if len(slots) != 3 || slots[0].Number != 1 || slots[1].Number != 3 || slots[2].Number != 16 {
			t.Fatalf("got slots %+v, want numbers 1, 3, 16", slots)
		}
		if slots[0].EnvName != "LYBER_API_KEY" || slots[1].EnvName != "LYBER_API_KEY_3" || slots[2].EnvName != "LYBER_API_KEY_16" {
			t.Fatalf("unexpected env names: %+v", slots)
		}
		if strings.Contains(slots[0].String(), "secret-1") || strings.Contains(slots[0].GoString(), "secret-1") {
			t.Fatalf("Slot formatting leaked secret value")
		}
	})

	t.Run("Load/missing primary wraps ErrUnset", func(t *testing.T) {
		for _, env := range []map[string]string{
			{"LYBER_API_KEY_2": "secret-2"},
			{"LYBER_API_KEY": "   "},
		} {
			_, err := Load(func(k string) string { return env[k] }, "LYBER_API_KEY")
			if !errors.Is(err, ErrUnset) || err.Error() != "LYBER_API_KEY is unset" {
				t.Fatalf("got err %v, want ErrUnset (%q)", err, "LYBER_API_KEY is unset")
			}
		}
	})

	for name, env := range map[string]map[string]string{
		"missing primary":      {"LYBER_API_KEY_2": "secret-2"},
		"slot 0":               {"LYBER_API_KEY": "secret-1", "LYBER_API_KEY_0": "secret-0"},
		"slot 1":               {"LYBER_API_KEY": "secret-1", "LYBER_API_KEY_1": "secret-1b"},
		"leading zero 02":      {"LYBER_API_KEY": "secret-1", "LYBER_API_KEY_02": "secret-2"},
		"leading zero 00":      {"LYBER_API_KEY": "secret-1", "LYBER_API_KEY_00": "secret-0"},
		"above 16":             {"LYBER_API_KEY": "secret-1", "LYBER_API_KEY_17": "secret-17"},
		"whitespace companion": {"LYBER_API_KEY": "secret-1", "LYBER_API_KEY_2": "   "},
		"duplicate value":      {"LYBER_API_KEY": "top-secret-val", "LYBER_API_KEY_2": "top-secret-val"},
	} {
		t.Run("Load/"+name, func(t *testing.T) {
			_, err := Load(func(k string) string { return env[k] }, "LYBER_API_KEY")
			if err == nil {
				t.Fatalf("Load expected error for %s, got nil", name)
			}
			if strings.Contains(err.Error(), "top-secret-val") || strings.Contains(err.Error(), "secret-") {
				t.Fatalf("error leaked secret value: %v", err)
			}
		})
	}

	for name, environ := range map[string][]string{
		"empty companion": {"LYBER_API_KEY=secret-1", "LYBER_API_KEY_2="},
		"above 64":        {"LYBER_API_KEY=secret-1", "LYBER_API_KEY_99=secret-99"},
		"leading zero":    {"LYBER_API_KEY=secret-1", "LYBER_API_KEY_02=secret-2"},
	} {
		t.Run("LoadEnviron/"+name, func(t *testing.T) {
			_, err := LoadEnviron(environ, "LYBER_API_KEY")
			if err == nil {
				t.Fatalf("LoadEnviron expected error for %s, got nil", name)
			}
			if strings.Contains(err.Error(), "secret-") {
				t.Fatalf("error leaked secret value: %v", err)
			}
		})
	}
}

func TestRendezvousAffinityIsStatelessGapStableAndHonorsModeAndFlag(t *testing.T) {
	slots := []Slot{
		{Number: 1, EnvName: "LYBER_API_KEY", Value: "k1"},
		{Number: 2, EnvName: "LYBER_API_KEY_2", Value: "k2"},
		{Number: 3, EnvName: "LYBER_API_KEY_3", Value: "k3"},
	}
	poolA := New("LYBER_API_KEY", slots)
	poolB := New("LYBER_API_KEY", slots)

	req, err := chat.ParseRequestBytes([]byte(`{"model":"kimi","messages":[{"role":"user","content":"hello world"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	d, _ := affinity.DigestOf(req)
	seed := SeedFromDigest("kimi", d)
	aff := Affinity{Seed: seed, HasSeed: true, UsePool: true}

	ordA := poolA.order(aff)
	ordB := poolB.order(aff)
	if len(ordA) != 3 || ordA[0].slot.EnvName != ordB[0].slot.EnvName || ordA[1].slot.EnvName != ordB[1].slot.EnvName {
		t.Fatalf("two independent pools disagreed: A=%v B=%v", ordA, ordB)
	}

	offOrd := poolA.order(Affinity{Seed: seed, HasSeed: true, UsePool: false})
	if len(offOrd) != 1 || offOrd[0].slot.EnvName != "LYBER_API_KEY" {
		t.Fatalf("flag off returned %v, want slot 1 only", offOrd)
	}

	winner := ordA[0].slot.EnvName
	var remaining []Slot
	removedOne := false
	for _, s := range slots {
		if !removedOne && s.EnvName != winner {
			removedOne = true
			continue
		}
		remaining = append(remaining, s)
	}
	poolGapped := New("LYBER_API_KEY", remaining)
	if got := poolGapped.order(aff)[0].slot.EnvName; got != winner {
		t.Fatalf("retiring non-winner shifted winner from %s to %s", winner, got)
	}

	standby := New("LYBER_API_KEY", slots, WithMode(ModeActiveStandby))
	stOrd := standby.order(aff)
	if stOrd[0].slot.Number != 1 || stOrd[1].slot.Number != 2 || stOrd[2].slot.Number != 3 {
		t.Fatalf("active-standby order = %v, want 1,2,3", stOrd)
	}

	seen := map[string]int{}
	for range 6 {
		got := poolA.order(Affinity{HasSeed: false, UsePool: true})[0].slot.EnvName
		seen[got]++
	}
	for _, s := range slots {
		if seen[s.EnvName] != 2 {
			t.Fatalf("round-robin distribution = %v, want 2 per slot", seen)
		}
	}

	wantPartitionSeed := sha256.Sum256([]byte("morse/key-affinity/v1\x00kimi\x00chat-abc-123"))
	if got := SeedFromPartition("kimi", "chat-abc-123"); got != wantPartitionSeed {
		t.Fatalf("SeedFromPartition = %x, want %x", got, wantPartitionSeed)
	}
}

type stubChatProvider struct {
	stream   func(ctx context.Context, c chat.Call, emit func(chat.Chunk) error) (chat.Usage, error)
	complete func(ctx context.Context, c chat.Call) (chat.Chunk, chat.Usage, error)
}

func (s stubChatProvider) Stream(ctx context.Context, c chat.Call, emit func(chat.Chunk) error) (chat.Usage, error) {
	return s.stream(ctx, c, emit)
}

func (s stubChatProvider) Complete(ctx context.Context, c chat.Call) (chat.Chunk, chat.Usage, error) {
	return s.complete(ctx, c)
}

type forwardingStubChatProvider struct{ stubChatProvider }

func (forwardingStubChatProvider) ForwardsSettings() {}

func TestWrapChatPreservesSettingsForwarder(t *testing.T) {
	slots := []Slot{
		{Number: 1, EnvName: "K", Value: "v1"},
		{Number: 2, EnvName: "K_2", Value: "v2"},
	}
	pool := New("K", slots)

	plain := WrapChat(pool, []chat.Provider{stubChatProvider{}, stubChatProvider{}})
	if _, ok := plain.(openaicompat.SettingsForwarder); ok {
		t.Fatalf("wrapped non-forwarder unexpectedly implemented SettingsForwarder")
	}
	fwd := WrapChat(pool, []chat.Provider{forwardingStubChatProvider{}, forwardingStubChatProvider{}})
	if _, ok := fwd.(openaicompat.SettingsForwarder); !ok {
		t.Fatalf("wrapped forwarder lost openaicompat.SettingsForwarder")
	}
}

func TestChatFailoverInActiveActiveModeAndCapMidstreamOneAttempt(t *testing.T) {
	slots := []Slot{
		{Number: 1, EnvName: "K", Value: "v1"},
		{Number: 2, EnvName: "K_2", Value: "v2"},
		{Number: 3, EnvName: "K_3", Value: "v3"},
		{Number: 4, EnvName: "K_4", Value: "v4"},
	}
	t.Run("active_active caps at 3 keys on pre-first-byte busy", func(t *testing.T) {
		pool := New("K", slots)
		var tried []string
		providers := make([]chat.Provider, len(slots))
		for i, s := range slots {
			name := s.EnvName
			providers[i] = stubChatProvider{
				stream: func(ctx context.Context, c chat.Call, emit func(chat.Chunk) error) (chat.Usage, error) {
					tried = append(tried, name)
					return chat.Usage{}, apierr.ErrUpstreamBusy
				},
			}
		}
		wrapped := WrapChat(pool, providers)
		ctx := WithAffinity(context.Background(), Affinity{Seed: sha256.Sum256([]byte("chat-1")), HasSeed: true, UsePool: true})
		_, err := wrapped.Stream(ctx, chat.Call{}, func(chat.Chunk) error { return nil })
		if !errors.Is(err, apierr.ErrUpstreamBusy) {
			t.Fatalf("got err %v, want ErrUpstreamBusy", err)
		}
		if len(tried) != 3 {
			t.Fatalf("tried %d keys (%v), want cap of 3", len(tried), tried)
		}
	})

	t.Run("never retries after first byte", func(t *testing.T) {
		pool := New("K", slots[:2])
		var calls atomic.Int32
		p := stubChatProvider{
			stream: func(ctx context.Context, c chat.Call, emit func(chat.Chunk) error) (chat.Usage, error) {
				calls.Add(1)
				_ = emit(chat.NewChunk([]byte(`{"text":"hi"}`)))
				return chat.Usage{}, apierr.ErrUpstream
			},
		}
		wrapped := WrapChat(pool, []chat.Provider{p, p})
		ctx := WithAffinity(context.Background(), Affinity{Seed: sha256.Sum256([]byte("chat-2")), HasSeed: true, UsePool: true})
		_, err := wrapped.Stream(ctx, chat.Call{}, func(chat.Chunk) error { return nil })
		if err == nil || calls.Load() != 1 {
			t.Fatalf("midstream break: calls=%d err=%v, want 1 call and error", calls.Load(), err)
		}
	})

	t.Run("honors OneAttempt and Lost", func(t *testing.T) {
		pool := New("K", slots[:2])
		var calls atomic.Int32
		busy := stubChatProvider{
			stream: func(ctx context.Context, c chat.Call, emit func(chat.Chunk) error) (chat.Usage, error) {
				calls.Add(1)
				return chat.Usage{}, apierr.ErrUpstreamBusy
			},
		}
		wrapped := WrapChat(pool, []chat.Provider{busy, busy})
		ctx := upstream.WithOneAttempt(WithAffinity(context.Background(), Affinity{UsePool: true}))
		_, _ = wrapped.Stream(ctx, chat.Call{}, func(chat.Chunk) error { return nil })
		if calls.Load() != 1 {
			t.Fatalf("OneAttempt made %d calls, want 1", calls.Load())
		}

		calls.Store(0)
		lostCtx := upstream.WithRace(WithAffinity(context.Background(), Affinity{UsePool: true}), func() bool { return true })
		_, _ = wrapped.Stream(lostCtx, chat.Call{}, func(chat.Chunk) error { return nil })
		if calls.Load() != 1 {
			t.Fatalf("Lost race made %d calls, want 1", calls.Load())
		}
	})

	t.Run("never fails over on non-failover outcomes", func(t *testing.T) {
		for _, errCase := range []error{
			apierr.ErrInvalidRequest,
			apierr.ErrContentFilter,
			apierr.ErrContextLengthExceeded,
			apierr.ErrUpstreamRefused,
			apierr.ErrUpstreamRetention,
		} {
			pool := New("K", slots[:2])
			var calls atomic.Int32
			p := stubChatProvider{
				complete: func(ctx context.Context, c chat.Call) (chat.Chunk, chat.Usage, error) {
					calls.Add(1)
					return chat.Chunk{}, chat.Usage{}, errCase
				},
			}
			wrapped := WrapChat(pool, []chat.Provider{p, p})
			ctx := WithAffinity(context.Background(), Affinity{UsePool: true})
			_, _, err := wrapped.Complete(ctx, chat.Call{})
			if !errors.Is(err, errCase) || calls.Load() != 1 {
				t.Fatalf("err %v: calls=%d got=%v, want 1 call", errCase, calls.Load(), err)
			}
		}
	})
}

func seedForSlot(pool *Pool, wantEnv string) [32]byte {
	for i := range 1000 {
		seed := sha256.Sum256([]byte("seed-" + string(rune('a'+i%26)) + string(rune('0'+i/26))))
		if pool.order(Affinity{Seed: seed, HasSeed: true, UsePool: true})[0].slot.EnvName == wantEnv {
			return seed
		}
	}
	panic("could not find seed for " + wantEnv)
}

func TestWrapperProbeRecoversKeyAndRestoresAffinityInActiveActiveMode(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	slots := []Slot{
		{Number: 1, EnvName: "LYBER_API_KEY", Value: "k1"},
		{Number: 2, EnvName: "LYBER_API_KEY_2", Value: "k2"},
	}
	pool := New("LYBER_API_KEY", slots, WithClock(clock))
	seed1 := seedForSlot(pool, "LYBER_API_KEY")
	ctx := WithAffinity(context.Background(), Affinity{Seed: seed1, HasSeed: true, UsePool: true})

	var k1Fail atomic.Bool
	k1Fail.Store(true)
	var k1Calls, k2Calls atomic.Int32
	p1 := stubChatProvider{complete: func(ctx context.Context, c chat.Call) (chat.Chunk, chat.Usage, error) {
		k1Calls.Add(1)
		if k1Fail.Load() {
			return chat.Chunk{}, chat.Usage{}, apierr.ErrUpstreamUnavailable
		}
		return chat.NewChunk([]byte(`"from-k1"`)), chat.Usage{}, nil
	}}
	p2 := stubChatProvider{complete: func(ctx context.Context, c chat.Call) (chat.Chunk, chat.Usage, error) {
		k2Calls.Add(1)
		return chat.NewChunk([]byte(`"from-k2"`)), chat.Usage{}, nil
	}}
	wrapped := WrapChat(pool, []chat.Provider{p1, p2})

	ch, _, err := wrapped.Complete(ctx, chat.Call{})
	if err != nil || chunkStr(ch) != `"from-k2"` || k1Calls.Load() != 1 || k2Calls.Load() != 1 {
		t.Fatalf("trip call: ch=%s err=%v k1=%d k2=%d", chunkStr(ch), err, k1Calls.Load(), k2Calls.Load())
	}

	advance(30 * time.Second)
	ch, _, err = wrapped.Complete(ctx, chat.Call{})
	if err != nil || chunkStr(ch) != `"from-k2"` || k1Calls.Load() != 1 || k2Calls.Load() != 2 {
		t.Fatalf("while open: ch=%s err=%v k1=%d k2=%d", chunkStr(ch), err, k1Calls.Load(), k2Calls.Load())
	}

	advance(30 * time.Second)
	ch, _, err = wrapped.Complete(ctx, chat.Call{})
	if err != nil || chunkStr(ch) != `"from-k2"` || k1Calls.Load() != 2 || k2Calls.Load() != 3 {
		t.Fatalf("failing probe did not run through wrapper and fail over: ch=%s err=%v k1=%d k2=%d", chunkStr(ch), err, k1Calls.Load(), k2Calls.Load())
	}

	advance(90 * time.Second)
	_, _, err = wrapped.Complete(ctx, chat.Call{})
	if err != nil || k1Calls.Load() != 2 {
		t.Fatalf("k1 probed too early under 120s backoff: k1=%d err=%v", k1Calls.Load(), err)
	}

	k1Fail.Store(false)
	advance(30 * time.Second)
	ch, _, err = wrapped.Complete(ctx, chat.Call{})
	if err != nil || chunkStr(ch) != `"from-k1"` || k1Calls.Load() != 3 {
		t.Fatalf("recovery probe did not restore k1: ch=%s err=%v k1=%d", chunkStr(ch), err, k1Calls.Load())
	}
	ch, _, err = wrapped.Complete(ctx, chat.Call{})
	if err != nil || chunkStr(ch) != `"from-k1"` || k1Calls.Load() != 4 || k2Calls.Load() != 4 {
		t.Fatalf("post-recovery turn did not keep k1 affinity: ch=%s err=%v k1=%d k2=%d", chunkStr(ch), err, k1Calls.Load(), k2Calls.Load())
	}
}

func TestPreTripOKDoesNotCloseOpenBreakerAndAllOpenFallsBackToEarliestExpiry(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	slots := []Slot{
		{Number: 1, EnvName: "LYBER_API_KEY", Value: "k1"},
		{Number: 2, EnvName: "LYBER_API_KEY_2", Value: "k2"},
	}
	pool := New("LYBER_API_KEY", slots, WithClock(clock))

	preTrip := attemptSlot{index: 0, slot: slots[0]}
	pool.recordOutcome(attemptSlot{index: 0, slot: slots[0]}, health.UpstreamUnavailable)
	pool.recordOutcome(preTrip, health.OK)
	if ord := pool.order(Affinity{UsePool: true}); len(ord) != 1 || ord[0].slot.EnvName != "LYBER_API_KEY_2" {
		t.Fatalf("pre-trip OK prematurely closed open breaker: order=%+v", ord)
	}

	now = now.Add(5 * time.Second)
	pool.recordOutcome(attemptSlot{index: 1, slot: slots[1]}, health.UpstreamUnavailable)
	ord := pool.order(Affinity{UsePool: true})
	if len(ord) != 1 || ord[0].slot.EnvName != "LYBER_API_KEY" || !ord[0].fallback {
		t.Fatalf("all-open fallback = %+v, want tagged slot 1", ord)
	}
}

func TestClientCancelEmitErrorAndLostRaceNeverTripKeyBreaker(t *testing.T) {
	slots := []Slot{
		{Number: 1, EnvName: "LYBER_API_KEY", Value: "k1"},
		{Number: 2, EnvName: "LYBER_API_KEY_2", Value: "k2"},
	}
	pool := New("LYBER_API_KEY", slots)
	seed1 := seedForSlot(pool, "LYBER_API_KEY")

	var k1Calls, k2Calls atomic.Int32
	p1 := stubChatProvider{
		stream: func(ctx context.Context, c chat.Call, emit func(chat.Chunk) error) (chat.Usage, error) {
			k1Calls.Add(1)
			if ctx.Err() != nil {
				return chat.Usage{}, ctx.Err()
			}
			if upstream.Lost(ctx) {
				return chat.Usage{}, upstream.ErrRaceLost
			}
			if err := emit(chat.NewChunk([]byte(`{"text":"hi"}`))); err != nil {
				return chat.Usage{}, err
			}
			return chat.Usage{}, nil
		},
	}
	p2 := stubChatProvider{
		stream: func(ctx context.Context, c chat.Call, emit func(chat.Chunk) error) (chat.Usage, error) {
			k2Calls.Add(1)
			return chat.Usage{}, nil
		},
	}
	wrapped := WrapChat(pool, []chat.Provider{p1, p2})

	for range 10 {
		ctx, cancel := context.WithCancel(WithAffinity(context.Background(), Affinity{Seed: seed1, HasSeed: true, UsePool: true}))
		cancel()
		_, _ = wrapped.Stream(ctx, chat.Call{}, func(chat.Chunk) error { return nil })
	}
	for range 10 {
		ctx := WithAffinity(context.Background(), Affinity{Seed: seed1, HasSeed: true, UsePool: true})
		_, _ = wrapped.Stream(ctx, chat.Call{}, func(chat.Chunk) error { return errors.New("client disconnected") })
	}
	for range 10 {
		ctx := upstream.WithRace(WithAffinity(context.Background(), Affinity{Seed: seed1, HasSeed: true, UsePool: true}), func() bool { return true })
		_, _ = wrapped.Stream(ctx, chat.Call{}, func(chat.Chunk) error { return nil })
	}
	if k2Calls.Load() != 0 {
		t.Fatalf("client-side stops caused %d failovers to k2, want 0", k2Calls.Load())
	}
	ctx := WithAffinity(context.Background(), Affinity{Seed: seed1, HasSeed: true, UsePool: true})
	if _, err := wrapped.Stream(ctx, chat.Call{}, func(chat.Chunk) error { return nil }); err != nil {
		t.Fatalf("post-cancel normal call failed: %v", err)
	}
	if k1Calls.Load() != 31 || k2Calls.Load() != 0 {
		t.Fatalf("k1 breaker tripped on client stops: k1=%d k2=%d", k1Calls.Load(), k2Calls.Load())
	}
}

type stubVerbatim struct {
	relay   func(context.Context, chat.Call, chat.E2EE, func(chat.Relayed) io.Writer) (chat.Replied, error)
	receipt func(context.Context, string) (json.RawMessage, error)
}

func (s stubVerbatim) Attest(context.Context, string) (chat.Attestation, error) {
	return chat.Attestation{}, nil
}
func (s stubVerbatim) Speaks() *chat.Scheme                         { return nil }
func (s stubVerbatim) Check(*chat.Request) error                    { return nil }
func (s stubVerbatim) SealPrompt(chat.E2EE, string) (string, error) { return "", nil }
func (s stubVerbatim) OnBehalf() chat.Provider                      { return stubChatProvider{} }
func (s stubVerbatim) Relay(ctx context.Context, c chat.Call, sealed chat.E2EE, begin func(chat.Relayed) io.Writer) (chat.Replied, error) {
	if s.relay != nil {
		return s.relay(ctx, c, sealed, begin)
	}
	return chat.Replied{}, nil
}
func (s stubVerbatim) Receipt(ctx context.Context, id string) (json.RawMessage, error) {
	return s.receipt(ctx, id)
}

func TestWrapVerbatimReceiptFallbackAndNoResendOnSentOnceBrokeSealOrV21(t *testing.T) {
	slots := []Slot{
		{Number: 1, EnvName: "PHALA_API_KEY", Value: "p1"},
		{Number: 2, EnvName: "PHALA_API_KEY_2", Value: "p2"},
	}
	pool := New("PHALA_API_KEY", slots)
	r1 := stubVerbatim{receipt: func(context.Context, string) (json.RawMessage, error) {
		return nil, upstream.Refused{Status: http.StatusNotFound}
	}}
	r2 := stubVerbatim{receipt: func(context.Context, string) (json.RawMessage, error) {
		return json.RawMessage(`{"slot":2}`), nil
	}}
	wrapped := WrapVerbatim(pool, []chat.VerbatimRoute{r1, r2})
	got, err := wrapped.Receipt(context.Background(), "rcpt-1")
	if err != nil || string(got) != `{"slot":2}` {
		t.Fatalf("Receipt fallback on 404: got %s, %v", got, err)
	}

	r1Forbidden := stubVerbatim{receipt: func(context.Context, string) (json.RawMessage, error) {
		return nil, upstream.Refused{Status: http.StatusForbidden}
	}}
	wrapped2 := WrapVerbatim(pool, []chat.VerbatimRoute{r1Forbidden, r2})
	got, err = wrapped2.Receipt(context.Background(), "rcpt-2")
	if err != nil || string(got) != `{"slot":2}` {
		t.Fatalf("Receipt fallback on 403: got %s, %v", got, err)
	}

	for _, errCase := range []error{chat.ErrSentOnce, chat.ErrSealBroken, e2ee.ErrNotApplied} {
		var calls atomic.Int32
		r := stubVerbatim{relay: func(context.Context, chat.Call, chat.E2EE, func(chat.Relayed) io.Writer) (chat.Replied, error) {
			calls.Add(1)
			return chat.Replied{}, errCase
		}}
		w := WrapVerbatim(New("PHALA_API_KEY", slots), []chat.VerbatimRoute{r, r})
		ctx := WithAffinity(context.Background(), Affinity{UsePool: true})
		_, err := w.Relay(ctx, chat.Call{}, nil, func(chat.Relayed) io.Writer { return io.Discard })
		if !errors.Is(err, errCase) || calls.Load() != 1 {
			t.Fatalf("err %v: calls=%d err=%v, want 1 call", errCase, calls.Load(), err)
		}
	}

	v21, sealed, err := e2ee.ParseHeaders(func(h string) string {
		switch h {
		case e2ee.HeaderVersion:
			return e2ee.Version21
		case e2ee.HeaderAlgo:
			return e2ee.AlgoV21
		case e2ee.HeaderClientKey:
			return strings.Repeat("a", 64)
		case e2ee.HeaderModelKey:
			return strings.Repeat("b", 64)
		case e2ee.HeaderNonce:
			return strings.Repeat("c", 64)
		case e2ee.HeaderTimestamp:
			return "1796528103"
		case e2ee.HeaderRequestKey:
			return strings.Repeat("d", 248)
		}
		return ""
	})
	if err != nil || !sealed || !v21.IsV21() {
		t.Fatalf("ParseHeaders v2.1: err=%v sealed=%v isV21=%v", err, sealed, v21.IsV21())
	}
	var v21Calls atomic.Int32
	rBusy := stubVerbatim{relay: func(context.Context, chat.Call, chat.E2EE, func(chat.Relayed) io.Writer) (chat.Replied, error) {
		v21Calls.Add(1)
		return chat.Replied{}, apierr.ErrUpstreamBusy
	}}
	wV21 := WrapVerbatim(New("PHALA_API_KEY", slots), []chat.VerbatimRoute{rBusy, rBusy})
	ctx := WithAffinity(context.Background(), Affinity{UsePool: true})
	_, _ = wV21.Relay(ctx, chat.Call{}, v21, func(chat.Relayed) io.Writer { return io.Discard })
	if v21Calls.Load() != 1 {
		t.Fatalf("v2.1 sealed chat resent to second key (%d calls), want 1", v21Calls.Load())
	}
}

type stubImageGen struct {
	gen func(context.Context, *media.ImageRequest) (media.Images, error)
}

func (s stubImageGen) Spec() media.ImageSpec                 { return media.ImageSpec{} }
func (s stubImageGen) CheckImages(*media.ImageRequest) error { return nil }
func (s stubImageGen) GenerateImages(ctx context.Context, req *media.ImageRequest) (media.Images, error) {
	return s.gen(ctx, req)
}
func (s stubImageGen) GenerateImagesUntil(ctx context.Context, _ <-chan struct{}, req *media.ImageRequest) (media.Images, error) {
	return s.gen(ctx, req)
}
func (s stubImageGen) FramesNeedConsent() bool { return true }

type stubSearcher func(context.Context, *web.SearchRequest) (web.Results, error)

func (f stubSearcher) Search(ctx context.Context, req *web.SearchRequest) (web.Results, error) {
	return f(ctx, req)
}

type stubFetcher func(context.Context, *web.FetchRequest) (web.Page, error)

func (f stubFetcher) Fetch(ctx context.Context, req *web.FetchRequest) (web.Page, error) {
	return f(ctx, req)
}

type stubTranscriber func(context.Context, *audio.Request) (audio.Transcript, error)

func (f stubTranscriber) Transcribe(ctx context.Context, req *audio.Request) (audio.Transcript, error) {
	return f(ctx, req)
}

type stubSpeaker func(context.Context, *speech.Request) (speech.Audio, error)

func (f stubSpeaker) Speak(ctx context.Context, req *speech.Request) (speech.Audio, error) {
	return f(ctx, req)
}

func TestStatelessNonChatWrappersFailOverAndPreserveInterfaces(t *testing.T) {
	slots := []Slot{
		{Number: 1, EnvName: "K", Value: "v1"},
		{Number: 2, EnvName: "K_2", Value: "v2"},
	}
	ctx := WithAffinity(context.Background(), Affinity{UsePool: true})

	pool := New("K", slots)
	img := WrapImages(pool, []media.ImageGenerator{
		stubImageGen{gen: func(context.Context, *media.ImageRequest) (media.Images, error) {
			return media.Images{}, apierr.ErrUpstreamBusy
		}},
		stubImageGen{gen: func(context.Context, *media.ImageRequest) (media.Images, error) {
			return media.Images{List: []media.Image{{}}}, nil
		}},
	})
	if _, ok := img.(media.Canceller); !ok {
		t.Fatalf("WrapImages lost media.Canceller")
	}
	if _, ok := img.(media.FrameConsentGated); !ok {
		t.Fatalf("WrapImages lost media.FrameConsentGated")
	}
	if res, err := img.GenerateImages(ctx, &media.ImageRequest{}); err != nil || len(res.List) != 1 {
		t.Fatalf("WrapImages failover: got %+v, %v", res, err)
	}

	sPool := New("K", slots)
	search := WrapSearch(sPool, []web.Searcher{
		stubSearcher(func(context.Context, *web.SearchRequest) (web.Results, error) {
			return web.Results{}, apierr.ErrUpstreamBusy
		}),
		stubSearcher(func(context.Context, *web.SearchRequest) (web.Results, error) { return web.Results{}, nil }),
	})
	if _, err := search.Search(ctx, &web.SearchRequest{}); err != nil {
		t.Fatalf("WrapSearch failover: %v", err)
	}

	fPool := New("K", slots)
	fetch := WrapFetch(fPool, []web.Fetcher{
		stubFetcher(func(context.Context, *web.FetchRequest) (web.Page, error) { return web.Page{}, apierr.ErrUpstreamBusy }),
		stubFetcher(func(context.Context, *web.FetchRequest) (web.Page, error) { return web.Page{}, nil }),
	})
	if _, err := fetch.Fetch(ctx, &web.FetchRequest{}); err != nil {
		t.Fatalf("WrapFetch failover: %v", err)
	}

	tPool := New("K", slots)
	tr := WrapTranscriber(tPool, []audio.Transcriber{
		stubTranscriber(func(context.Context, *audio.Request) (audio.Transcript, error) {
			return audio.Transcript{}, apierr.ErrUpstreamBusy
		}),
		stubTranscriber(func(context.Context, *audio.Request) (audio.Transcript, error) { return audio.Transcript{}, nil }),
	})
	if _, err := tr.Transcribe(ctx, &audio.Request{}); err != nil {
		t.Fatalf("WrapTranscriber failover: %v", err)
	}

	spPool := New("K", slots)
	sp := WrapSpeaker(spPool, []speech.Speaker{
		stubSpeaker(func(context.Context, *speech.Request) (speech.Audio, error) {
			return speech.Audio{}, apierr.ErrUpstreamBusy
		}),
		stubSpeaker(func(context.Context, *speech.Request) (speech.Audio, error) { return speech.Audio{}, nil }),
	})
	if _, err := sp.Speak(ctx, &speech.Request{}); err != nil {
		t.Fatalf("WrapSpeaker failover: %v", err)
	}
}

func chunkStr(ch chat.Chunk) string {
	var b strings.Builder
	_, _ = ch.WriteTo(&b)
	return b.String()
}
