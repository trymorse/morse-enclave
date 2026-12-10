package productimage

import (
	"bytes"
	"context"
	"encoding/binary"
	"expvar"
	"hash/crc32"
	"image"
	"image/color"
	"image/png"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

type fixedResolver struct{ addr netip.Addr }

func (r fixedResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{r.addr}, nil
}

type redirectDialer struct{ target string }

func (d redirectDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, d.target)
}

func pngHeaderOnly(w, h uint32) []byte {
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:4], w)
	binary.BigEndian.PutUint32(ihdr[4:8], h)
	ihdr[8] = 8
	ihdr[9] = 0
	crc := crc32.NewIEEE()
	crc.Write([]byte("IHDR"))
	crc.Write(ihdr)
	out := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
	out = binary.BigEndian.AppendUint32(out, uint32(len(ihdr)))
	out = append(out, "IHDR"...)
	out = append(out, ihdr...)
	return binary.BigEndian.AppendUint32(out, crc.Sum32())
}

func solidPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.SetRGBA(x, y, color.RGBA{R: 40, G: 120, B: 200, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func TestShrinkRejectsOversizedSideBeforeDecoding(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		want string
	}{
		{"tall-1x16M", pngHeaderOnly(1, 16_000_000), StepPixels},
		{"wide-16Mx1", pngHeaderOnly(16_000_000, 1), StepPixels},
		{"just-over-width", pngHeaderOnly(maxSide+1, 1), StepPixels},
		{"just-over-height", pngHeaderOnly(1, maxSide+1), StepPixels},
		{"boundary-8192x1", solidPNG(t, maxSide, 1), StepOK},
		{"normal-400x400", solidPNG(t, 400, 400), StepOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data, step := shrink(tc.data)
			if step != tc.want {
				t.Fatalf("shrink(%s) step = %q, want %q", tc.name, step, tc.want)
			}
			if tc.want == StepOK && data == "" {
				t.Fatalf("shrink(%s) returned empty data URL on StepOK", tc.name)
			}
		})
	}
}

func fetchCounter(step string) int64 {
	v := fetches.Get(step)
	if v == nil {
		return 0
	}
	n, ok := v.(*expvar.Int)
	if !ok {
		return 0
	}
	return n.Value()
}

func TestFetchRejectsOversizedSideViaHTTPS(t *testing.T) {
	tall := pngHeaderOnly(1, 16_000_000)
	wide := pngHeaderOnly(16_000_000, 1)
	normal := solidPNG(t, 400, 400)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		switch r.URL.Path {
		case "/tall.png":
			_, _ = w.Write(tall)
		case "/wide.png":
			_, _ = w.Write(wide)
		default:
			_, _ = w.Write(normal)
		}
	}))
	defer srv.Close()

	trust, ok := srv.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport")
	}
	fetcher := NewWith(
		fixedResolver{addr: netip.MustParseAddr("93.184.216.34")},
		redirectDialer{target: srv.Listener.Addr().String()},
		trust,
	)

	for _, path := range []string{"/tall.png", "/wide.png"} {
		before := fetchCounter(StepPixels)
		if data, ok := fetcher.Fetch(t.Context(), "https://example.com"+path); ok || data != "" {
			t.Fatalf("Fetch(%s) = (%q, %v), want empty and false", path, data, ok)
		}
		if after := fetchCounter(StepPixels); after != before+1 {
			t.Fatalf("Fetch(%s) pixels counter = %d, want %d (must reject with StepPixels before decode)", path, after, before+1)
		}
	}
	if data, ok := fetcher.Fetch(t.Context(), "https://example.com/normal.png"); !ok || data == "" {
		t.Fatalf("Fetch(normal.png) = (%q, %v), want non-empty data URL and true", data, ok)
	}
}
