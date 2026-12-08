//go:build linux

package vsock

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func listenLocalVsock(t *testing.T, port uint32) net.Listener {
	t.Helper()
	ln, err := Listen(port)
	if err != nil {
		if errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.ENODEV) || errors.Is(err, unix.EPROTONOSUPPORT) {
			t.Skipf("AF_VSOCK unavailable on this kernel: %v", err)
		}
		t.Fatalf("Listen(%d): %v", port, err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func TestDialContextWaitsForConnectAndExchangesHTTPOverLocalVsock(t *testing.T) {
	const testPort = 18080
	ln := listenLocalVsock(t, testPort)

	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("vsock-ok"))
	})}
	go srv.Serve(ln)
	defer srv.Close()

	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return DialContext(ctx, unix.VMADDR_CID_LOCAL, testPort)
		},
	}}
	ctx := t.Context()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://vsock.local/ping", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, unix.ENODEV) || errors.Is(err, unix.EHOSTUNREACH) || errors.Is(err, unix.EAFNOSUPPORT) {
			t.Skipf("vsock_loopback (VMADDR_CID_LOCAL) not loaded on this host: %v", err)
		}
		t.Fatalf("HTTP over AF_VSOCK failed: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "vsock-ok" {
		t.Fatalf("got %d %q, want 200 vsock-ok", resp.StatusCode, body)
	}

	if c, err := DialContext(ctx, unix.VMADDR_CID_LOCAL, testPort+1); err == nil {
		c.Close()
		t.Fatalf("DialContext to unlistening port %d succeeded, want error", testPort+1)
	}
}

func TestHTTPKeepAliveReusesVsockConnWithoutCancelingRequestContext(t *testing.T) {
	ln := listenLocalVsock(t, unix.VMADDR_PORT_ANY)
	port := ln.Addr().(Addr).Port

	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("X-Remote", r.RemoteAddr)
		if err := r.Context().Err(); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("alive"))
	})}
	go srv.Serve(ln)
	defer srv.Close()

	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return DialContext(ctx, unix.VMADDR_CID_LOCAL, port)
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}

	var firstRemote string
	for i, step := range []struct {
		method string
		body   []byte
	}{
		{http.MethodGet, nil},
		{http.MethodPost, []byte(`{"step":"open"}`)},
		{http.MethodPost, []byte(`{"step":"run"}`)},
	} {
		req, err := http.NewRequestWithContext(t.Context(), step.method, "http://vsock.local/step", bytes.NewReader(step.body))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			if errors.Is(err, unix.ENODEV) || errors.Is(err, unix.EHOSTUNREACH) || errors.Is(err, unix.EAFNOSUPPORT) {
				t.Skipf("vsock_loopback (VMADDR_CID_LOCAL) not loaded on this host: %v", err)
			}
			t.Fatalf("request %d (%s): %v", i+1, step.method, err)
		}
		body, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			t.Fatalf("request %d read: %v", i+1, readErr)
		}
		if resp.StatusCode != http.StatusOK || string(body) != "alive" {
			t.Fatalf("request %d (%s): status=%d body=%q, want 200 alive", i+1, step.method, resp.StatusCode, string(body))
		}
		remote := resp.Header.Get("X-Remote")
		if i == 0 {
			firstRemote = remote
		} else if remote != firstRemote {
			t.Fatalf("request %d used remote %q, want keep-alive reuse of %q", i+1, remote, firstRemote)
		}
	}
}

func TestOpErrPreservesNetErrorEOFAndClosedContracts(t *testing.T) {
	local := Addr{CID: unix.VMADDR_CID_LOCAL, Port: 8080}
	remote := Addr{CID: unix.VMADDR_CID_LOCAL, Port: 40000}

	if got := opErr("read", local, remote, nil); got != nil {
		t.Fatalf("opErr(nil) = %v, want nil", got)
	}
	if got := opErr("read", local, remote, io.EOF); got != io.EOF {
		t.Fatalf("opErr(io.EOF) = %v, want unwrapped io.EOF", got)
	}

	timeoutErr := opErr("read", local, remote, &os.PathError{Op: "read", Path: "vsock:1:40000", Err: os.ErrDeadlineExceeded})
	ne, ok := timeoutErr.(net.Error)
	if !ok {
		t.Fatalf("timeout error %T does not implement net.Error", timeoutErr)
	}
	if !ne.Timeout() || !ne.Temporary() || !errors.Is(timeoutErr, os.ErrDeadlineExceeded) {
		t.Fatalf("timeout error = %v (Timeout=%v Temporary=%v IsDeadline=%v), want true/true/true",
			timeoutErr, ne.Timeout(), ne.Temporary(), errors.Is(timeoutErr, os.ErrDeadlineExceeded))
	}

	closedErr := opErr("read", local, remote, &os.PathError{Op: "read", Path: "vsock:1:40000", Err: os.ErrClosed})
	if !errors.Is(closedErr, net.ErrClosed) {
		t.Fatalf("closed error = %v, want errors.Is(net.ErrClosed)", closedErr)
	}

	for _, errno := range []error{unix.ECONNABORTED, unix.ECONNRESET} {
		acceptErr := opErr("accept", nil, local, errno)
		ae, ok := acceptErr.(net.Error)
		if !ok || !ae.Temporary() {
			t.Fatalf("accept %v -> %T (Temporary=%v), want temporary net.Error", errno, acceptErr, ok && ae.Temporary())
		}
	}
}

func TestListenerCloseWakesBlockedAcceptWithNetErrClosed(t *testing.T) {
	ln := listenLocalVsock(t, unix.VMADDR_PORT_ANY)
	errCh := make(chan error, 1)
	go func() {
		_, err := ln.Accept()
		errCh <- err
	}()
	if err := ln.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	err := <-errCh
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after Close returned %v, want errors.Is(net.ErrClosed)", err)
	}
	if _, ok := err.(net.Error); !ok {
		t.Fatalf("Accept after Close returned %T, want net.Error", err)
	}
}
