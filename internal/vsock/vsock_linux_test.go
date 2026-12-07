//go:build linux

package vsock

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDialContextWaitsForConnectAndExchangesHTTPOverLocalVsock(t *testing.T) {
	const testPort = 18080
	ln, err := Listen(testPort)
	if err != nil {
		if errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.ENODEV) || errors.Is(err, unix.EPROTONOSUPPORT) {
			t.Skipf("AF_VSOCK unavailable on this kernel: %v", err)
		}
		t.Fatalf("Listen(%d): %v", testPort, err)
	}
	defer ln.Close()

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
