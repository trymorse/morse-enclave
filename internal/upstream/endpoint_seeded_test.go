// test-kind: Seeded and generated-input runs

package upstream_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"morse/backend/internal/upstream"
)

func assertEndpointGuards(t *testing.T, ep upstream.Endpoint, srv *httptest.Server, seed int) {
	t.Helper()
	blockedWord := fmt.Sprintf("forbidden-%d", seed)
	ctx := upstream.WithEgress(context.Background(), func(body []byte) error {
		if bytes.Contains(body, []byte(blockedWord)) {
			return errors.New("blocked")
		}
		return nil
	})
	if _, err := ep.Open(ctx, upstream.Request{Method: http.MethodPost, Path: "/ok", Body: []byte(blockedWord)}); !errors.Is(err, upstream.ErrEgressRefused) {
		t.Fatalf("seed %d: egress refusal err = %v, want ErrEgressRefused", seed, err)
	}

	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/ok", io.NopCloser(strings.NewReader("once")))
	if _, err := upstream.Do(srv.Client(), req); !errors.Is(err, upstream.ErrEgressRefused) {
		t.Fatalf("seed %d: non-repeatable body err = %v, want ErrEgressRefused", seed, err)
	}

	raceCtx := upstream.WithRace(context.Background(), func() bool { return true })
	if _, err := ep.Open(raceCtx, upstream.Request{Method: http.MethodPost, Path: "/ok", Body: []byte(`{}`)}); !errors.Is(err, upstream.ErrRaceLost) {
		t.Fatalf("seed %d: lost race err = %v, want ErrRaceLost", seed, err)
	}
}

func TestSeededUpstreamEndpointAuthConfirmEgressAndRace(t *testing.T) {
	rng := rand.New(rand.NewPCG(4272, 14))
	var gotAuths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuths = append([]string(nil), r.Header.Values("Authorization")...)
		if r.URL.Path == "/bad-confirm" {
			w.Header().Set("X-Confirm", "no")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("X-Confirm", "yes")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()

	confirmErr := errors.New("missing confirmation")
	ep := upstream.Endpoint{
		BaseURL: srv.URL,
		Auth:    upstream.Bearer("real-secret"),
		Confirm: func(h func(string) string) error {
			if h("X-Confirm") != "yes" {
				return confirmErr
			}
			return nil
		},
		AnswerWait: time.Second,
	}
	if ep.Host() != "127.0.0.1" {
		t.Fatalf("Host() = %q, want 127.0.0.1", ep.Host())
	}

	for i := range 16 {
		h := http.Header{"authorization": {fmt.Sprintf("Bearer forged-%d", rng.IntN(1000))}}
		resp, err := ep.Open(context.Background(), upstream.Request{
			Method: http.MethodPost,
			Path:   "/ok",
			Header: h,
			Body:   []byte(fmt.Sprintf(`{"n":%d}`, i)),
		})
		if err != nil {
			t.Fatalf("seed %d: Open /ok: %v", i, err)
		}
		resp.Body.Close()
		if len(gotAuths) != 1 || gotAuths[0] != "Bearer real-secret" {
			t.Fatalf("seed %d: Authorization headers = %q, want [Bearer real-secret]", i, gotAuths)
		}
		if _, err := ep.Open(context.Background(), upstream.Request{Method: http.MethodGet, Path: "/bad-confirm"}); !errors.Is(err, confirmErr) {
			t.Fatalf("seed %d: Open /bad-confirm err = %v, want confirmErr", i, err)
		}
		assertEndpointGuards(t, ep, srv, rng.IntN(10000))
	}
}

// why: a clock times only the first call it sees, and only a call that opens its own connection takes a handshake, so a
// seeded handshake and answer time come back as the first clock's spans, and the next clock, on the pooled connection,
// reports reuse with no handshake.
func TestSeededCallClockTimesTheHandshakeOfANewConnectionOnly(t *testing.T) {
	rng := rand.New(rand.NewPCG(4272, 62))
	for range 8 {
		shaking, held := time.Duration(1+rng.IntN(50))*time.Millisecond, time.Duration(1+rng.IntN(500))*time.Millisecond
		synctest.Test(t, func(t *testing.T) {
			srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				time.Sleep(held)
				_, _ = io.WriteString(w, "{}")
			}))
			srv.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				time.Sleep(shaking)
				return nil, nil
			}}
			vendor := upstream.Endpoint{BaseURL: "https://example.com", HTTP: srv.Client()}
			for i, want := range []upstream.CallTimes{{TLS: shaking, Connect: shaking, Sent: shaking, Head: held}, {Reused: true, Head: held}} {
				if got := timeTwoCalls(t, vendor); got != want {
					t.Errorf("clock %d with a %v handshake and a %v answer: %+v, want %+v", i+1, shaking, held, got, want)
				}
			}
		})
	}
}

func timeTwoCalls(t *testing.T, vendor upstream.Endpoint) upstream.CallTimes {
	t.Helper()
	var clock upstream.CallClock
	for range 2 {
		resp, err := vendor.Open(upstream.WithCallClock(context.Background(), &clock), upstream.Request{Method: http.MethodPost, Body: []byte("{}")})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	return clock.Times()
}

// why: net/http calls WroteRequest only once the whole body has left, so a vendor that answers while the body is still
// going out is heard first; the send then ends at the answer, and the head reads at least 1ns so the leg keeps its time
// to first byte.
func TestSeededCallClockEndsTheSendAtAnAnswerThatBeatsTheWriteCallback(t *testing.T) {
	rng := rand.New(rand.NewPCG(4272, 87))
	for range 8 {
		held, lag := time.Duration(1+rng.IntN(50))*time.Millisecond, time.Duration(1+rng.IntN(500))*time.Millisecond
		synctest.Test(t, func(t *testing.T) {
			answered := make(chan struct{})
			srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				rc := http.NewResponseController(w)
				if err := rc.EnableFullDuplex(); err != nil {
					t.Error(err)
				}
				time.Sleep(held)
				w.WriteHeader(http.StatusOK)
				if err := rc.Flush(); err != nil {
					t.Error(err)
				}
				time.Sleep(lag)
				close(answered)
				_, _ = io.Copy(io.Discard, r.Body)
			}))
			vendor := upstream.Endpoint{BaseURL: "http://example.com", HTTP: uplinkHeldUntil(t, srv.Client(), answered)}
			var clock upstream.CallClock
			resp, err := vendor.Open(upstream.WithCallClock(context.Background(), &clock), upstream.Request{Method: http.MethodPost, Body: bytes.Repeat([]byte("x"), 1<<20)})
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			want := upstream.CallTimes{Sent: held, Head: time.Nanosecond}
			if got := clock.Times(); got != want {
				t.Errorf("an answer after %v whose body leaves %v later: %+v, want %+v", held, lag, got, want)
			}
		})
	}
}

// why: the in-memory network takes any write at once, so the body's second write waits for the vendor's answer, as a
// slow uplink still carries a large body after its first bytes have left.
type heldConn struct {
	net.Conn
	release <-chan struct{}
	writes  int
}

func (c *heldConn) Write(b []byte) (int, error) {
	c.writes++
	if c.writes == 2 {
		<-c.release
	}
	return c.Conn.Write(b)
}

func uplinkHeldUntil(t *testing.T, client *http.Client, release <-chan struct{}) *http.Client {
	t.Helper()
	base, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("the test server's client goes through %T, want *http.Transport", client.Transport)
	}
	transport := base.Clone()
	dial := transport.DialContext
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &heldConn{Conn: conn, release: release}, nil
	}
	return &http.Client{Transport: transport}
}
