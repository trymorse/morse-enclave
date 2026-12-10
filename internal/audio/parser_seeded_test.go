package audio

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"mime/multipart"
	"strings"
	"testing"
)

func buildWAV(channels, bits, rate int, samples []byte) []byte {
	byteRate := rate * channels * (bits / 8)
	blockAlign := channels * (bits / 8)
	var b bytes.Buffer
	write := func(v any) {
		if err := binary.Write(&b, binary.LittleEndian, v); err != nil {
			panic(err)
		}
	}
	b.WriteString("RIFF")
	write(uint32(36 + len(samples)))
	b.WriteString("WAVEfmt ")
	write(uint32(16))
	write(uint16(1))
	write(uint16(channels))
	write(uint32(rate))
	write(uint32(byteRate))
	write(uint16(blockAlign))
	write(uint16(bits))
	b.WriteString("data")
	write(uint32(len(samples)))
	b.Write(samples)
	return b.Bytes()
}

func encodeMultipart(fields [][2]string, file []byte, includeFile bool) (string, []byte) {
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	for _, f := range fields {
		_ = w.WriteField(f[0], f[1])
	}
	if includeFile {
		p, _ := w.CreateFormFile("file", "dictation.wav")
		_, _ = p.Write(file)
	}
	_ = w.Close()
	return w.FormDataContentType(), b.Bytes()
}

func TestSeededAudioRequestParserAndTranscriptCodec(t *testing.T) {
	t.Log("intent: ParseRequest accepts valid 16-bit PCM WAV multipart forms across rates/channels/languages, refuses malformed or over-long audio, and Transcript writes OpenAI json")
	rng := rand.New(rand.NewPCG(0x61756469, 0x6f736565))

	for _, rate := range []int{minSampleRate, 16_000, 24_000, 44_100, maxSampleRate} {
		for _, ch := range []int{1, 2} {
			assertValidAudioCase(t, rng, rate, ch)
		}
	}

	assertAudioParserRejections(t)
	assertTranscriptCodec(t)
}

func assertValidAudioCase(t *testing.T, rng *rand.Rand, rate, ch int) {
	t.Helper()
	samples := make([]byte, 2*ch*(1+rng.IntN(32)))
	for i := range samples {
		samples[i] = byte(rng.Uint32())
	}
	lang := Languages[rng.IntN(len(Languages))]
	wav := buildWAV(ch, 16, rate, samples)
	ct, body := encodeMultipart([][2]string{{"model", "whisper-large-v3"}, {"language", lang}, {"response_format", "json"}}, wav, true)
	req, err := ParseRequest(ct, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("rate=%d ch=%d lang=%s: %v", rate, ch, lang, err)
	}
	if req.Model != "whisper-large-v3" || req.Language() != lang || !bytes.Equal(req.Audio(), wav) {
		t.Fatalf("parsed mismatch: %+v", req)
	}
	if strings.Contains(req.String(), string(samples)) || req.GoString() != req.String() {
		t.Errorf("String/GoString leaked audio or mismatched: %q", req.String())
	}
}

func assertAudioParserRejections(t *testing.T) {
	t.Helper()
	validWAV := buildWAV(1, 16, 16_000, make([]byte, 64))
	if _, err := ParseRequest("application/json", strings.NewReader(`{}`)); err == nil {
		t.Error("json content-type accepted")
	}
	if _, err := ParseRequest("multipart/form-data; boundary=abc", strings.NewReader("not-multipart")); err == nil {
		t.Error("malformed multipart accepted")
	}
	ct, body := encodeMultipart([][2]string{{"model", "m"}, {"model", "m"}}, validWAV, true)
	if _, err := ParseRequest(ct, bytes.NewReader(body)); err == nil {
		t.Error("duplicate field accepted")
	}
	ct, body = encodeMultipart([][2]string{{"model", "m"}, {"unknown", "1"}}, validWAV, true)
	if _, err := ParseRequest(ct, bytes.NewReader(body)); err == nil {
		t.Error("unknown field accepted")
	}
	ct, body = encodeMultipart([][2]string{{"model", "m"}, {"language", "zz"}}, validWAV, true)
	if _, err := ParseRequest(ct, bytes.NewReader(body)); err == nil {
		t.Error("unknown language accepted")
	}
	ct, body = encodeMultipart([][2]string{{"model", "m"}, {"response_format", "text"}}, validWAV, true)
	if _, err := ParseRequest(ct, bytes.NewReader(body)); err == nil {
		t.Error("non-json response_format accepted")
	}
	ct, body = encodeMultipart([][2]string{{"model", strings.Repeat("a", maxFieldBytes+1)}}, validWAV, true)
	if _, err := ParseRequest(ct, bytes.NewReader(body)); err == nil {
		t.Error("oversized field accepted")
	}
	ct, body = encodeMultipart(nil, validWAV, true)
	if _, err := ParseRequest(ct, bytes.NewReader(body)); err == nil {
		t.Error("missing model accepted")
	}
	ct, body = encodeMultipart([][2]string{{"model", "m"}}, nil, false)
	if _, err := ParseRequest(ct, bytes.NewReader(body)); err == nil {
		t.Error("missing file accepted")
	}
	badWAVs := [][]byte{
		{},
		[]byte("not a wav"),
		buildWAV(3, 16, 16_000, make([]byte, 12)),
		buildWAV(1, 8, 16_000, make([]byte, 12)),
		buildWAV(1, 16, 4_000, make([]byte, 12)),
		buildWAV(1, 16, 96_000, make([]byte, 12)),
		buildWAV(1, 16, 16_000, nil),
	}
	for i, w := range badWAVs {
		ct, body = encodeMultipart([][2]string{{"model", "m"}}, w, true)
		if _, err := ParseRequest(ct, bytes.NewReader(body)); err == nil {
			t.Errorf("bad wav %d accepted", i)
		}
	}
	tooLong := buildWAV(1, 16, 8_000, make([]byte, 8_000*2*MaxSeconds+2))
	ct, body = encodeMultipart([][2]string{{"model", "m"}}, tooLong, true)
	if _, err := ParseRequest(ct, bytes.NewReader(body)); !errors.Is(err, ErrTooLong) {
		t.Errorf("too long wav: %v, want ErrTooLong", err)
	}
	errRead := errors.New("boom")
	ct, _ = encodeMultipart([][2]string{{"model", "m"}}, validWAV, true)
	if _, err := ParseRequest(ct, failingReader{err: errRead}); !errors.Is(err, errRead) {
		t.Errorf("source read error: %v, want %v", err, errRead)
	}
}

type failingReader struct{ err error }

func (f failingReader) Read([]byte) (int, error) { return 0, f.err }

func assertTranscriptCodec(t *testing.T) {
	t.Helper()
	tr := NewTranscript("  hello world  ", 2.1)
	if tr.Text() != "hello world" || tr.Seconds() != 3 {
		t.Errorf("transcript = %q %ds, want hello world 3s", tr.Text(), tr.Seconds())
	}
	if strings.Contains(tr.String(), "hello") || tr.GoString() != tr.String() {
		t.Errorf("transcript String leaked text: %q", tr.String())
	}
	var out bytes.Buffer
	if err := WriteTranscript(&out, tr); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(out.String()); got != `{"text":"hello world","usage":{"type":"duration","seconds":3}}` {
		t.Errorf("WriteTranscript = %s", got)
	}
	if ct, err := SealedContentType("multipart/form-data; boundary=xyz"); err != nil || ct != "multipart/form-data; boundary=xyz" {
		t.Errorf("SealedContentType valid = %q %v", ct, err)
	}
	if _, err := SealedContentType("application/json"); err == nil {
		t.Error("SealedContentType accepted json")
	}
	if _, err := ReadSealed(bytes.NewReader(nil)); err == nil {
		t.Error("empty sealed body accepted")
	}
	if _, err := ReadSealed(strings.NewReader("not-ehbp")); err == nil {
		t.Error("non-ehbp sealed body accepted")
	}
	if _, err := ReadSealed(failingReader{err: io.ErrUnexpectedEOF}); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("ReadSealed failing reader = %v", err)
	}
	assertAudioEdgeCases(t)
}

type failAfterReader struct {
	data []byte
	pos  int
	err  error
}

func (r *failAfterReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, r.err
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

func assertAudioEdgeCases(t *testing.T) {
	t.Helper()
	unnamed := "--b\r\nContent-Disposition: form-data\r\n\r\nval\r\n--b--\r\n"
	if _, err := ParseRequest("multipart/form-data; boundary=b", strings.NewReader(unnamed)); err == nil {
		t.Error("unnamed multipart part accepted")
	}
	filePrefix := "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\n\r\nRIFF"
	if _, err := ParseRequest("multipart/form-data; boundary=b", &failAfterReader{data: []byte(filePrefix), err: io.ErrUnexpectedEOF}); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("file part read error = %v", err)
	}
	fieldPrefix := "--b\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nwhisp"
	if _, err := ParseRequest("multipart/form-data; boundary=b", &failAfterReader{data: []byte(fieldPrefix), err: io.ErrUnexpectedEOF}); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("field part read error = %v", err)
	}
	shortFmt := []byte("RIFF\x24\x00\x00\x00WAVEfmt \x08\x00\x00\x0012345678data\x04\x00\x00\x00abcd")
	dataBeforeFmt := []byte("RIFF\x24\x00\x00\x00WAVEdata\x04\x00\x00\x00abcd")
	oversizedJunk := []byte("RIFF\x24\x00\x00\x00WAVEJUNK\xff\xff\x00\x00abcd")
	for _, bad := range [][]byte{shortFmt, dataBeforeFmt, oversizedJunk} {
		if err := checkWAV(bad); err == nil {
			t.Errorf("checkWAV accepted malformed wav len=%d", len(bad))
		}
	}
}
