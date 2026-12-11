//go:build linux

package vsock_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"testing"

	"golang.org/x/sys/unix"

	"morse/backend/internal/vsock"
)

func TestSeededVsockLinuxRejectsZeroPortAndCanceledOrUnreachableDials(t *testing.T) {
	if _, err := vsock.Listen(0); err == nil {
		t.Fatal("Listen(0) succeeded, want error")
	}
	if _, err := vsock.DialContext(context.Background(), 2, 0); err == nil {
		t.Fatal("DialContext port 0 succeeded, want error")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := vsock.DialContext(canceled, 2, 12345); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled DialContext err = %v, want context.Canceled", err)
	}

	rng := rand.New(rand.NewPCG(4272, 5))
	for i := range 4 {
		port := uint32(40000 + rng.IntN(20000))
		conn, err := vsock.DialContext(context.Background(), 1, port)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("seed %d: DialContext to unbound port %d succeeded", i, port)
		}
	}
}

// why: a dial waits for the peer only when its connect is still in progress at its first check, which over the
// loopback is some dials and not others, so the run dials one listener many times.
func TestSeededVsockLinuxDialsAListenerAndExchangesItsBytes(t *testing.T) {
	ln, err := vsock.Listen(unix.VMADDR_PORT_ANY)
	if errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.ENODEV) || errors.Is(err, unix.EPROTONOSUPPORT) {
		t.Skipf("AF_VSOCK unavailable on this kernel: %v", err)
	}
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go echoEach(ln)
	addr, ok := ln.Addr().(vsock.Addr)
	if !ok {
		t.Fatalf("listener address %T, want vsock.Addr", ln.Addr())
	}

	rng := rand.New(rand.NewPCG(4272, 6))
	for i := range 256 {
		sent := make([]byte, 1+rng.IntN(4096))
		for j := range sent {
			sent[j] = byte(rng.IntN(256))
		}
		got, err := exchange(t.Context(), addr.Port, sent)
		if i == 0 && (errors.Is(err, unix.ENODEV) || errors.Is(err, unix.EHOSTUNREACH)) {
			t.Skipf("vsock_loopback (VMADDR_CID_LOCAL) not loaded on this host: %v", err)
		}
		if err != nil {
			t.Fatalf("seed %d: exchanging %d bytes: %v", i, len(sent), err)
		}
		if !bytes.Equal(got, sent) {
			t.Fatalf("seed %d: the listener echoed %d bytes that differ from the %d sent", i, len(got), len(sent))
		}
	}
}

func echoEach(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}()
	}
}

func exchange(ctx context.Context, port uint32, sent []byte) ([]byte, error) {
	c, err := vsock.DialContext(ctx, unix.VMADDR_CID_LOCAL, port)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if _, err := c.Write(sent); err != nil {
		return nil, err
	}
	got := make([]byte, len(sent))
	_, err = io.ReadFull(c, got)
	return got, err
}
