package ehbp

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"io"
	"sync"
)

const (
	HeaderContentEncoding = "Ehbp-Content-Encoding"
	EncodingGzip          = "gzip"
	CompressPadStep       = 8 << 10
	AdmitRequestPadStep   = 2 << 10
	AdmitReplyPadStep     = 256
	compressHeaderLen     = 4
)

// why: binding non-empty Ehbp-Content-Encoding into HPKE AAD makes header stripping fail AEAD while keeping nil AAD
// for uncompressed exchanges so Tinfoil and attested clients stay wire-compatible.
func EncodingAAD(encoding string) []byte {
	if encoding == "" {
		return nil
	}
	return []byte("ehbp-content-encoding:" + encoding)
}

func PadJSON(raw []byte, step int) []byte {
	if step <= 0 {
		return raw
	}
	target := ((len(raw) + step - 1) / step) * step
	if target == 0 {
		target = step
	}
	out := make([]byte, target)
	copy(out, raw)
	for i := len(raw); i < target; i++ {
		out[i] = ' '
	}
	return out
}

var (
	ErrDecompressedTooLarge = errors.New("ehbp: decompressed request exceeds maximum body size")
	ErrInvalidCompressed    = errors.New("ehbp: invalid compressed request body")

	bestSpeedGzipWriters = sync.Pool{New: func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return w
	}}
)

func CompressPadded(plain []byte) ([]byte, bool, error) {
	if len(plain) <= CompressPadStep {
		return nil, false, nil
	}
	var compressed bytes.Buffer
	w, ok := bestSpeedGzipWriters.Get().(*gzip.Writer)
	if !ok || w == nil {
		var err error
		w, err = gzip.NewWriterLevel(&compressed, gzip.BestSpeed)
		if err != nil {
			return nil, false, err
		}
	} else {
		w.Reset(&compressed)
	}
	defer func() {
		w.Reset(io.Discard)
		bestSpeedGzipWriters.Put(w)
	}()
	if _, err := w.Write(plain); err != nil {
		_ = w.Close()
		return nil, false, err
	}
	if err := w.Close(); err != nil {
		return nil, false, err
	}
	gzLen := compressed.Len()
	// why: padding compressed frames to fixed 8 KiB steps limits CRIME-style length leakage across the edge.
	paddedLen := ((compressHeaderLen + gzLen + CompressPadStep - 1) / CompressPadStep) * CompressPadStep
	if paddedLen >= len(plain) {
		return nil, false, nil
	}
	out := make([]byte, paddedLen)
	binary.BigEndian.PutUint32(out[:compressHeaderLen], uint32(gzLen))
	copy(out[compressHeaderLen:], compressed.Bytes())
	return out, true, nil
}

func DecompressPadded(framed []byte, maxDecompressed int) ([]byte, error) {
	if maxDecompressed < 0 || len(framed) < compressHeaderLen {
		return nil, ErrInvalidCompressed
	}
	gzLen := binary.BigEndian.Uint32(framed[:compressHeaderLen])
	if gzLen == 0 || uint64(gzLen) > uint64(len(framed)-compressHeaderLen) {
		return nil, ErrInvalidCompressed
	}
	end := compressHeaderLen + int(gzLen)
	for _, b := range framed[end:] {
		if b != 0 {
			return nil, ErrInvalidCompressed
		}
	}
	src := bytes.NewReader(framed[compressHeaderLen:end])
	gz, err := gzip.NewReader(src)
	if err != nil {
		return nil, ErrInvalidCompressed
	}
	defer gz.Close()
	gz.Multistream(false)
	out, err := io.ReadAll(io.LimitReader(gz, int64(maxDecompressed)+1))
	if len(out) > maxDecompressed {
		return nil, ErrDecompressedTooLarge
	}
	if err != nil {
		return nil, ErrInvalidCompressed
	}
	if err := gz.Close(); err != nil || src.Len() != 0 {
		return nil, ErrInvalidCompressed
	}
	return out, nil
}
