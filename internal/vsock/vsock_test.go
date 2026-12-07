package vsock

import (
	"context"
	"testing"
)

func TestParseAddrAndPort(t *testing.T) {
	got, err := ParseAddr("16:8080")
	if err != nil || got != (Addr{CID: 16, Port: 8080}) || got.String() != "16:8080" || got.Network() != "vsock" {
		t.Fatalf("ParseAddr(16:8080) = %+v %v, want {16 8080}", got, err)
	}
	for _, bad := range []string{"", "16", "0:8080", "16:0", "16:8080:1", "abc:8080", "16:abc", "-1:8080"} {
		if _, err := ParseAddr(bad); err == nil {
			t.Errorf("ParseAddr(%q) succeeded, want error", bad)
		}
	}
	if port, err := ParsePort("8080"); err != nil || port != 8080 {
		t.Fatalf("ParsePort(8080) = %d %v, want 8080", port, err)
	}
	for _, bad := range []string{"", "0", "abc", "-1"} {
		if _, err := ParsePort(bad); err == nil {
			t.Errorf("ParsePort(%q) succeeded, want error", bad)
		}
	}
}

func TestDialContextRejectsZeroPortAndCanceledContext(t *testing.T) {
	if _, err := DialContext(context.Background(), 16, 0); err == nil {
		t.Fatal("DialContext with port 0 succeeded, want error")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := DialContext(ctx, 16, 8080); err == nil {
		t.Fatal("DialContext with canceled context succeeded, want error")
	}
	if _, err := Listen(0); err == nil {
		t.Fatal("Listen with port 0 succeeded, want error")
	}
}
