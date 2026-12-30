package ehbp_test

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"morse/backend/internal/e2ee/ehbp"
	"morse/backend/internal/seal"
)

func seededCodingJSON(r *rand.Rand, target int) []byte {
	phrases := []string{
		`{"role":"user","content":"Inspect server/cmd/modelhost/sealed.go and verify the cap."},`,
		`{"role":"assistant","content":"Checking ehbpseal.OpenRequestWith and seal.MaxBody."},`,
		`{"role":"tool","content":"func (h *host) unseal(w http.ResponseWriter, r *http.Request) {}"},`,
	}
	var b strings.Builder
	b.Grow(target + 128)
	b.WriteString(`{"model":"deepseek-v4.1-flash","messages":[`)
	for b.Len() < target {
		b.WriteString(phrases[r.IntN(len(phrases))])
	}
	b.WriteString(`{"role":"user","content":"done"}]}`)
	return []byte(b.String())
}

func makeRawGzipFrame(t *testing.T, gz []byte, padExtra int) []byte {
	t.Helper()
	out := make([]byte, 4+len(gz)+padExtra)
	binary.BigEndian.PutUint32(out[:4], uint32(len(gz)))
	copy(out[4:], gz)
	return out
}

func gzipBytes(t *testing.T, plain []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func seededCompressInput(r *rand.Rand, i int) []byte {
	switch i % 6 {
	case 0:
		return seededCodingJSON(r, (1+r.IntN(48))*(1<<10))
	case 1:
		return bytes.Repeat([]byte{'a'}, r.IntN(ehbp.CompressPadStep+1))
	case 2:
		n := ehbp.CompressPadStep + 1 + r.IntN(64<<10)
		out := make([]byte, n)
		for j := range out {
			out[j] = byte(r.Uint32())
		}
		return out
	case 3:
		steps := 1 + r.IntN(16)
		delta := r.IntN(3) - 1
		out := bytes.Repeat([]byte("morse-prompt-"), (steps*ehbp.CompressPadStep+delta)/13+1)
		return out[:steps*ehbp.CompressPadStep+delta]
	case 4:
		return bytes.Repeat([]byte("{\"k\":\"value\"}\n"), 1+r.IntN(4000))
	default:
		return seededCodingJSON(r, 128<<10+r.IntN(256<<10))
	}
}

func assertCompressPaddedCase(t *testing.T, plain []byte, replay string) {
	t.Helper()
	framed, used, err := ehbp.CompressPadded(plain)
	if err != nil {
		t.Fatalf("%s: CompressPadded error: %v", replay, err)
	}
	if len(plain) <= ehbp.CompressPadStep && used {
		t.Fatalf("%s: compressed payload of len %d <= pad step %d", replay, len(plain), ehbp.CompressPadStep)
	}
	if !used {
		if framed != nil {
			t.Fatalf("%s: skipped compression returned non-nil slice", replay)
		}
		return
	}
	if len(framed) == 0 || len(framed)%ehbp.CompressPadStep != 0 {
		t.Fatalf("%s: framed len %d is not a positive multiple of %d", replay, len(framed), ehbp.CompressPadStep)
	}
	if len(framed) >= len(plain) {
		t.Fatalf("%s: framed len %d >= plain len %d", replay, len(framed), len(plain))
	}
	got, err := ehbp.DecompressPadded(framed, len(plain))
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("%s: round-trip failed: err=%v got=%d want=%d", replay, err, len(got), len(plain))
	}
}

func TestSeededCompressPaddedRoundTripAndAlignment(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(10992, 1))
	for i := range 500 {
		plain := seededCompressInput(r, i)
		replay := fmt.Sprintf("case=%d len=%d; replay: go test ./internal/e2ee/ehbp -run '^TestSeededCompressPaddedRoundTripAndAlignment$'", i, len(plain))
		assertCompressPaddedCase(t, plain, replay)
	}
}

func assertDecompressError(t *testing.T, frame []byte, maxCap int, want error, replay, label string) {
	t.Helper()
	if _, err := ehbp.DecompressPadded(frame, maxCap); !errors.Is(err, want) {
		t.Fatalf("%s: %s got err=%v, want %v", replay, label, err, want)
	}
}

func checkDecompressMalformedCase(t *testing.T, r *rand.Rand, i, maxCap int, replay string) {
	t.Helper()
	switch i % 8 {
	case 0:
		exact := bytes.Repeat([]byte{'A'}, maxCap)
		frame := makeRawGzipFrame(t, gzipBytes(t, exact), r.IntN(64))
		got, err := ehbp.DecompressPadded(frame, maxCap)
		if err != nil || !bytes.Equal(got, exact) {
			t.Fatalf("%s: exact cap failed: err=%v len=%d", replay, err, len(got))
		}
	case 1:
		frame := makeRawGzipFrame(t, gzipBytes(t, bytes.Repeat([]byte{'A'}, maxCap+1)), r.IntN(64))
		assertDecompressError(t, frame, maxCap, ehbp.ErrDecompressedTooLarge, replay, "maxCap+1")
	case 2:
		frame := makeRawGzipFrame(t, gzipBytes(t, make([]byte, maxCap*8)), 16)
		assertDecompressError(t, frame, maxCap, ehbp.ErrDecompressedTooLarge, replay, "bomb")
	case 3:
		frame := makeRawGzipFrame(t, append(gzipBytes(t, []byte("part1")), gzipBytes(t, []byte("part2"))...), 0)
		assertDecompressError(t, frame, maxCap, ehbp.ErrInvalidCompressed, replay, "multistream")
	case 4:
		gz := gzipBytes(t, []byte("hello"))
		pad := 1 + r.IntN(64)
		frame := makeRawGzipFrame(t, gz, pad)
		frame[4+len(gz)+r.IntN(pad)] = byte(1 + r.IntN(255))
		assertDecompressError(t, frame, maxCap, ehbp.ErrInvalidCompressed, replay, "non-zero padding")
	case 5:
		gz := gzipBytes(t, bytes.Repeat([]byte("corrupt-me"), 10))
		gz[10+r.IntN(len(gz)-10)] ^= 0xff
		assertDecompressError(t, makeRawGzipFrame(t, gz, 0), maxCap, ehbp.ErrInvalidCompressed, replay, "flipped gzip byte")
	case 6:
		assertDecompressError(t, make([]byte, r.IntN(4)), maxCap, ehbp.ErrInvalidCompressed, replay, "truncated header")
	case 7:
		gz := gzipBytes(t, []byte("hi"))
		frame := makeRawGzipFrame(t, gz, 0)
		binary.BigEndian.PutUint32(frame[:4], uint32(len(gz)+1+r.IntN(100)))
		assertDecompressError(t, frame, maxCap, ehbp.ErrInvalidCompressed, replay, "declared length past frame end")
	}
}

func TestSeededDecompressPaddedCapAndMalformedRejection(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(10992, 2))
	for i := range 500 {
		maxCap := 128 + r.IntN(16<<10)
		replay := fmt.Sprintf("case=%d maxCap=%d; replay: go test ./internal/e2ee/ehbp -run '^TestSeededDecompressPaddedCapAndMalformedRejection$'", i, maxCap)
		checkDecompressMalformedCase(t, r, i, maxCap, replay)
	}
}

func TestDecompressPaddedStopsRealSealMaxBodyZipBomb(t *testing.T) {
	t.Parallel()
	zeros := make([]byte, seal.MaxBody+1)
	gz := gzipBytes(t, zeros)
	if len(gz) >= 64<<10 {
		t.Fatalf("expected compact zip bomb, got %d bytes", len(gz))
	}
	frame := makeRawGzipFrame(t, gz, 0)
	if _, err := ehbp.DecompressPadded(frame, seal.MaxBody); !errors.Is(err, ehbp.ErrDecompressedTooLarge) {
		t.Fatalf("seal.MaxBody+1 zip bomb got err=%v, want ErrDecompressedTooLarge", err)
	}
}

func checkEncodingAADDistinct(t *testing.T) {
	t.Helper()
	if got := ehbp.EncodingAAD(""); got != nil {
		t.Fatalf("EncodingAAD(\"\") = %q, want nil", got)
	}
	encodings := []string{"gzip", "GZIP", "br", "zstd", "gzip ", " gzip"}
	seen := make(map[string]string, len(encodings))
	for _, enc := range encodings {
		aad := ehbp.EncodingAAD(enc)
		if len(aad) == 0 {
			t.Fatalf("EncodingAAD(%q) is empty", enc)
		}
		if prev, dup := seen[string(aad)]; dup {
			t.Fatalf("EncodingAAD(%q) collided with EncodingAAD(%q)", enc, prev)
		}
		seen[string(aad)] = enc
	}
}

func checkPadJSONCase(t *testing.T, r *rand.Rand, i, step int) {
	t.Helper()
	payload := map[string]string{"v": strings.Repeat("x", r.IntN(step*2+7))}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	padded := ehbp.PadJSON(raw, step)
	if len(padded) == 0 || len(padded)%step != 0 || len(padded) < len(raw) || len(padded)-len(raw) >= step {
		t.Fatalf("case=%d step=%d raw=%d padded=%d", i, step, len(raw), len(padded))
	}
	if !bytes.HasPrefix(padded, raw) || len(bytes.TrimRight(padded[len(raw):], " ")) != 0 {
		t.Fatalf("case=%d padded bytes malformed", i)
	}
	var roundTrip map[string]string
	if err := json.Unmarshal(padded, &roundTrip); err != nil || roundTrip["v"] != payload["v"] {
		t.Fatalf("case=%d round-trip err=%v", i, err)
	}
}

func TestSeededPadJSONAndEncodingAAD(t *testing.T) {
	t.Parallel()
	checkEncodingAADDistinct(t)
	r := rand.New(rand.NewPCG(11319, 1))
	steps := []int{64, 256, 1024, ehbp.AdmitRequestPadStep}
	for i := range 256 {
		checkPadJSONCase(t, r, i, steps[i%len(steps)])
	}
	if empty := ehbp.PadJSON(nil, 256); len(empty) != 256 {
		t.Fatalf("PadJSON(nil, 256) len = %d, want 256", len(empty))
	}
}
