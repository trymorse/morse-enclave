package upstream_test

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"morse/backend/internal/upstream"
)

func TestACallClockTimesTheFirstCallsConnectionAndTheVendorsAnswerAndSeesTheNextReuseIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const dialing, shaking, held = 3 * time.Millisecond, 7 * time.Millisecond, 50 * time.Millisecond
		srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(held)
			io.WriteString(w, "{}")
		}))
		srv.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			time.Sleep(shaking)
			return nil, nil
		}}
		client := srv.Client()
		transport := client.Transport.(*http.Transport)
		dial := transport.DialTLSContext
		// why: the in-memory network connects at once and tells httptrace nothing, so this dialer takes the time and
		// reports it as net.Dialer does.
		transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			trace := httptrace.ContextClientTrace(ctx)
			trace.ConnectStart(network, addr)
			time.Sleep(dialing)
			conn, err := dial(ctx, network, addr)
			trace.ConnectDone(network, addr, err)
			return conn, err
		}
		vendor := upstream.Endpoint{BaseURL: "https://example.com", HTTP: client}
		call := func() upstream.CallTimes {
			t.Helper()
			var clock upstream.CallClock
			ctx := upstream.WithCallClock(context.Background(), &clock)
			for range 2 {
				resp, err := vendor.Open(ctx, upstream.Request{Method: http.MethodPost, Body: []byte("{}")})
				if err != nil {
					t.Fatal(err)
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
			return clock.Times()
		}
		connected := dialing + shaking
		if got, want := call(), (upstream.CallTimes{Dial: dialing, TLS: shaking, Connect: connected, Sent: connected, Head: held}); got != want {
			t.Errorf("first call %+v, want %+v: a new connection, then the %v the vendor held its answer", got, want, held)
		}
		if got, want := call(), (upstream.CallTimes{Reused: true, Head: held}); got != want {
			t.Errorf("next call %+v, want %+v: the pooled connection reused with no dial or handshake", got, want)
		}
	})
}

func TestAVendorAnswerSeenBeforeTheWriteIsReportedIsStillTimedAndTheSendEndsByIt(t *testing.T) {
	for _, writeReported := range []bool{true, false} {
		var answered time.Time
		vendor := upstream.Endpoint{BaseURL: "http://vendor.invalid", HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			trace := httptrace.ContextClientTrace(r.Context())
			trace.GotConn(httptrace.GotConnInfo{})
			trace.GotFirstResponseByte()
			answered = time.Now()
			if writeReported {
				trace.WroteRequest(httptrace.WroteRequestInfo{})
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
		})}}
		var clock upstream.CallClock
		began := time.Now()
		resp, err := vendor.Open(upstream.WithCallClock(context.Background(), &clock), upstream.Request{Method: http.MethodPost, Body: []byte("{}")})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if got := clock.Times(); got.Head <= 0 || got.Sent < got.Connect || got.Sent > answered.Sub(began) {
			t.Errorf("write reported after the answer %v: %+v, want the answer timed and the send ended by the answer %v in", writeReported, got, answered.Sub(began))
		}
	}
}

func TestAContextWithNoCallClockSendsAsBefore(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "{}") }))
	t.Cleanup(srv.Close)
	resp, err := upstream.Endpoint{BaseURL: srv.URL, HTTP: srv.Client()}.Open(context.Background(), upstream.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}
