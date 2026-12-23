package clipframes

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"slices"

	"github.com/Eyevinn/mp4ff/mp4"
	"github.com/go-avkit/h264/decoder"
	"golang.org/x/image/draw"
)

const (
	fewest       = 16
	most         = 64
	longEdge     = 768
	jpegQuality  = 85
	maxFrameMBs  = 1 << 16
	maxClipParts = 1 << 16
	naluLength   = 4
)

var ErrUnreadable = errors.New("clipframes: the clip can't be read whole")

// why: decoding keeps a processor busy for seconds and the enclave has two, which every chat it relays shares, so
// clips are decoded one at a time.
var decoding = make(chan struct{}, 1)

func Stills(ctx context.Context, clip []byte) (dataURLs []string, err error) {
	select {
	case decoding <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-decoding }()
	// why: the clip is a vendor's bytes and both parsers index into them, so a panic on a malformed one is an
	// unreadable clip and never the end of the process and the chats it is relaying.
	defer func() {
		if p := recover(); p != nil {
			dataURLs, err = nil, fmt.Errorf("%w: %v", ErrUnreadable, p)
		}
	}()
	t, err := videoTrack(clip)
	if err != nil {
		return nil, err
	}
	return t.read(ctx)
}

type track struct {
	clip    []byte
	trak    *mp4.TrakBox
	headers []byte
	samples int
	stills  int
}

func videoTrack(clip []byte) (track, error) {
	file, err := mp4.DecodeFile(bytes.NewReader(clip), mp4.WithDecodeMode(mp4.DecModeLazyMdat))
	if err != nil {
		return track{}, fmt.Errorf("%w: %w", ErrUnreadable, err)
	}
	if file.IsFragmented() || file.Moov == nil {
		return track{}, fmt.Errorf("%w: it has no whole index", ErrUnreadable)
	}
	var found *mp4.TrakBox
	for _, trak := range file.Moov.Traks {
		switch {
		case trak.Mdia.Hdlr.HandlerType != "vide":
		case found != nil:
			return track{}, fmt.Errorf("%w: it has more than one video track", ErrUnreadable)
		default:
			found = trak
		}
	}
	if found == nil {
		return track{}, fmt.Errorf("%w: it has no video track", ErrUnreadable)
	}
	table := found.Mdia.Minf.Stbl
	if len(table.Stsd.Children) != 1 || table.Stsd.AvcX == nil || table.Stsd.AvcX.AvcC == nil {
		return track{}, fmt.Errorf("%w: its video is not H.264 of one kind", ErrUnreadable)
	}
	samples := int(found.GetNrSamples())
	if samples == 0 || samples > maxClipParts || found.Mdia.Mdhd.Timescale == 0 {
		return track{}, fmt.Errorf("%w: it has %d pictures", ErrUnreadable, samples)
	}
	seconds := int(found.Mdia.Mdhd.Duration / uint64(found.Mdia.Mdhd.Timescale))
	var headers []byte
	for _, unit := range slices.Concat(table.Stsd.AvcX.AvcC.SPSnalus, table.Stsd.AvcX.AvcC.PPSnalus) {
		headers = appendUnit(headers, unit)
	}
	return track{clip: clip, trak: found, headers: headers, samples: samples, stills: stillsOf(samples, seconds)}, nil
}

func stillsOf(samples, seconds int) int { return min(samples, most, max(fewest, seconds+2)) }

type reader struct {
	track
	seen   int
	stills []string
}

func (r *reader) take(frames []*decoder.Frame, err error) error {
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnreadable, err)
	}
	for _, f := range frames {
		if err := r.see(f); err != nil {
			return err
		}
	}
	return nil
}

func (r *reader) see(f *decoder.Frame) error {
	at := r.seen
	r.seen++
	if len(r.stills) == r.track.stills || at != r.at(len(r.stills)) {
		return nil
	}
	still, err := jpegOf(f)
	if err != nil {
		return err
	}
	r.stills = append(r.stills, "data:image/jpeg;base64,"+base64.StdEncoding.EncodeToString(still))
	return nil
}

func (t track) read(ctx context.Context) ([]string, error) {
	d := decoder.New(decoder.Limits{MaxFrameMBs: maxFrameMBs})
	r := &reader{track: t}
	if err := r.take(d.Decode(t.headers)); err != nil {
		return nil, err
	}
	for n := 1; n <= t.samples; n++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		picture, err := t.sample(uint32(n))
		if err != nil {
			return nil, err
		}
		if err := r.take(d.Decode(picture)); err != nil {
			return nil, err
		}
	}
	if err := r.take(d.Flush()); err != nil {
		return nil, err
	}
	if r.seen != t.samples {
		return nil, fmt.Errorf("%w: %d of its %d pictures decoded", ErrUnreadable, r.seen, t.samples)
	}
	return r.stills, nil
}

func (t track) at(still int) int {
	if t.stills == 1 {
		return 0
	}
	return still * (t.samples - 1) / (t.stills - 1)
}

func (t track) sample(n uint32) ([]byte, error) {
	ranges, err := t.trak.GetRangesForSampleInterval(n, n)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnreadable, err)
	}
	var picture []byte
	for _, r := range ranges {
		if r.Offset > uint64(len(t.clip)) || r.Size > uint64(len(t.clip))-r.Offset {
			return nil, fmt.Errorf("%w: it was cut short", ErrUnreadable)
		}
		for units := t.clip[r.Offset : r.Offset+r.Size]; len(units) > 0; {
			if len(units) < naluLength {
				return nil, fmt.Errorf("%w: a picture is cut short", ErrUnreadable)
			}
			size := uint64(units[0])<<24 | uint64(units[1])<<16 | uint64(units[2])<<8 | uint64(units[3])
			if size > uint64(len(units)-naluLength) {
				return nil, fmt.Errorf("%w: a picture is cut short", ErrUnreadable)
			}
			picture = appendUnit(picture, units[naluLength:naluLength+size])
			units = units[naluLength+size:]
		}
	}
	return picture, nil
}

func appendUnit(stream, unit []byte) []byte {
	return append(append(stream, 0, 0, 0, 1), unit...)
}

func jpegOf(f *decoder.Frame) ([]byte, error) {
	src := &image.YCbCr{
		Y: f.Y, Cb: f.Cb, Cr: f.Cr, YStride: f.StrideY, CStride: f.StrideC,
		SubsampleRatio: image.YCbCrSubsampleRatio420, Rect: image.Rect(0, 0, f.Width, f.Height),
	}
	size := src.Rect
	if long := max(f.Width, f.Height); long > longEdge {
		size = image.Rect(0, 0, max(f.Width*longEdge/long, 1), max(f.Height*longEdge/long, 1))
	}
	still := image.NewRGBA(size)
	draw.ApproxBiLinear.Scale(still, size, src, src.Rect, draw.Src, nil)
	var out bytes.Buffer
	if err := jpeg.Encode(&out, still, &jpeg.Options{Quality: jpegQuality}); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
