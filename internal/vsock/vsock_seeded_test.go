package vsock_test

import (
	"fmt"
	"math/rand/v2"
	"testing"

	"morse/backend/internal/vsock"
)

func TestSeededVsockAddrParser(t *testing.T) {
	rng := rand.New(rand.NewPCG(4272, 4))
	for i := range 32 {
		cid := uint32(1 + rng.IntN(65000))
		port := uint32(1 + rng.IntN(65000))
		raw := fmt.Sprintf(" %d:%d ", cid, port)
		addr, err := vsock.ParseAddr(raw)
		if err != nil {
			t.Fatalf("seed %d: ParseAddr(%q): %v", i, raw, err)
		}
		if addr.CID != cid || addr.Port != port || addr.Network() != "vsock" || addr.String() != fmt.Sprintf("%d:%d", cid, port) {
			t.Fatalf("seed %d: unexpected addr %+v", i, addr)
		}
	}
	for _, bad := range []string{"", "16", "16:80:90", "0:8080", "abc:8080", "16:0", "16:bad"} {
		if got, err := vsock.ParseAddr(bad); err == nil {
			t.Fatalf("ParseAddr(%q) = %+v, want error", bad, got)
		}
	}
	for _, bad := range []string{"", "0", "-1", "notaport", "4294967296"} {
		if got, err := vsock.ParsePort(bad); err == nil {
			t.Fatalf("ParsePort(%q) = %d, want error", bad, got)
		}
	}
}
