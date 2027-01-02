package aimark

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
)

var ErrSigned = errors.New("aimark: a clip its maker already signed")

type Reading interface{ reading() }

type Marked struct {
	recordAt, moovAt, size int64
	record, moov           []byte
}

type Resume struct {
	Head []byte
	Why  error
}

type Reread struct{ Why error }

func (Marked) reading() {}
func (Resume) reading() {}
func (Reread) reading() {}

// why: everything but the picture and sound data is held in memory, and the longest clip a model makes needs far less.
const maxHeld = 16 << 20

var c2paUserType = []byte{0xd8, 0xfe, 0xc3, 0xd6, 0x1b, 0x0e, 0x48, 0x3c, 0x92, 0x97, 0x58, 0x28, 0x87, 0x7e, 0xc4, 0x81}

// why: C2PA 2.4 section A.5 puts the record before the clip's own data and hashes that data, so a clip can only be marked
// once it was read whole. It is read twice rather than held, which costs the same memory for any length of clip.
func (s *Signer) Clip(r io.Reader) Reading {
	c := &clipReader{r: r, sum: sha256.New()}
	marked, err := c.read(s)
	switch {
	case err == nil:
		return marked
	case !c.streamed && (errors.Is(err, ErrSigned) || errors.Is(err, ErrUnmarkable)):
		return Resume{Head: c.head.Bytes(), Why: err}
	}
	return Reread{Why: err}
}

type clipReader struct {
	r        io.Reader
	sum      hash.Hash
	head     bytes.Buffer
	streamed bool
	hasData  bool
	at       int64
	held     int64
	shift    int64
	out      Marked
}

func (c *clipReader) read(s *Signer) (Marked, error) {
	n := newNames()
	blank, err := s.clipBox(n, make([]byte, sha256.Size))
	if err != nil {
		return Marked{}, err
	}
	c.shift = int64(len(blank))
	for first := true; ; first = false {
		start := c.at
		b, err := c.next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Marked{}, err
		}
		if first != (b.kind == "ftyp") {
			return Marked{}, fmt.Errorf("%w: a clip that does not open with its one type box", ErrUnmarkable)
		}
		if err := c.add(b, start); err != nil {
			return Marked{}, err
		}
	}
	if c.out.moov == nil || !c.hasData {
		return Marked{}, fmt.Errorf("%w: a clip without a movie box or its data", ErrUnmarkable)
	}
	c.out.size = c.at + c.shift
	if c.out.record, err = s.clipBox(n, c.sum.Sum(nil)); err != nil {
		return Marked{}, err
	}
	return c.out, nil
}

func (c *clipReader) add(b clipBox, start int64) error {
	if b.kind == "ftyp" {
		_, err := c.hold(b)
		c.out.recordAt = c.at
		return err
	}
	c.sum.Write(binary.BigEndian.AppendUint64(nil, uint64(start+c.shift)))
	if b.kind == "mdat" {
		c.hasData = true
		return c.stream(b)
	}
	whole, err := c.hold(b)
	if err != nil {
		return err
	}
	body := whole[len(b.header):]
	switch b.kind {
	case "uuid":
		if bytes.HasPrefix(body, c2paUserType) {
			return ErrSigned
		}
	case "moov":
		if c.out.moov != nil {
			return fmt.Errorf("%w: a clip with two movie boxes", ErrUnmarkable)
		}
		if err := shiftOffsets(body, c.out.recordAt, c.shift); err != nil {
			return err
		}
		c.out.moovAt, c.out.moov = start, whole
	case "moof", "mfra", "sidx", "ssix", "meta":
		return fmt.Errorf("%w: a clip in pieces", ErrUnmarkable)
	}
	c.sum.Write(whole)
	return nil
}

func (s *Signer) clipBox(n names, sum []byte) ([]byte, error) {
	record, err := s.record(n, Generated, clipHash{
		Exclusions: []boxExclusion{{XPath: "/uuid", Data: []boxMatch{{Offset: 8, Value: c2paUserType}}}, {XPath: "/ftyp"}, {XPath: "/mfra"}},
		Algorithm:  hashAlgorithm, Hash: sum,
	})
	if err != nil {
		return nil, err
	}
	version, noMerkle := make([]byte, 4), make([]byte, 8)
	return box("uuid", c2paUserType, version, []byte("manifest\x00"), noMerkle, record), nil
}

type clipBox struct {
	kind   string
	header []byte
	body   int64
}

// why: an mdat box of size 0 runs to the end of the file.
const toTheEnd = -1

func (c *clipReader) take(n int) ([]byte, error) {
	b := make([]byte, n)
	got, err := io.ReadFull(c.r, b)
	c.at += int64(got)
	if !c.streamed {
		c.head.Write(b[:got])
	}
	return b, err
}

func (c *clipReader) next() (clipBox, error) {
	header, err := c.take(8)
	if err != nil {
		return clipBox{}, err
	}
	b := clipBox{kind: string(header[4:]), header: header}
	size := uint64(binary.BigEndian.Uint32(header))
	switch size {
	case 0:
		if b.kind != "mdat" {
			return clipBox{}, fmt.Errorf("%w: a clip with a box of no size", ErrUnmarkable)
		}
		b.body = toTheEnd
		return b, nil
	case 1:
		large, err := c.take(8)
		if err != nil {
			return clipBox{}, cutShort(err)
		}
		b.header = append(header, large...)
		size = binary.BigEndian.Uint64(large)
	}
	if size < uint64(len(b.header)) || size > math.MaxInt64/2 {
		return clipBox{}, fmt.Errorf("%w: a clip with a box of a wrong size", ErrUnmarkable)
	}
	b.body = int64(size) - int64(len(b.header))
	return b, nil
}

func (c *clipReader) hold(b clipBox) ([]byte, error) {
	if c.held += b.body; c.held > maxHeld {
		return nil, fmt.Errorf("%w: a clip with too much beside its picture", ErrUnmarkable)
	}
	body, err := c.take(int(b.body))
	if err != nil {
		return nil, cutShort(err)
	}
	return append(bytes.Clone(b.header), body...), nil
}

func (c *clipReader) stream(b clipBox) error {
	c.streamed = true
	c.head = bytes.Buffer{}
	c.sum.Write(b.header)
	if b.body == toTheEnd {
		n, err := io.Copy(c.sum, c.r)
		c.at += n
		return err
	}
	n, err := io.CopyN(c.sum, c.r, b.body)
	c.at += n
	return cutShort(err)
}

func cutShort(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

func shiftOffsets(boxes []byte, recordAt, shift int64) error {
	for len(boxes) > 0 {
		if len(boxes) < 8 {
			return fmt.Errorf("%w: a clip whose movie box could not be walked", ErrUnmarkable)
		}
		size := int64(binary.BigEndian.Uint32(boxes))
		if size < 8 || size > int64(len(boxes)) {
			return fmt.Errorf("%w: a clip whose movie box could not be walked", ErrUnmarkable)
		}
		body := boxes[8:size]
		var err error
		switch string(boxes[4:8]) {
		case "trak", "mdia", "minf", "stbl":
			err = shiftOffsets(body, recordAt, shift)
		case "stco":
			err = shiftTable(body, 4, recordAt, shift)
		case "co64":
			err = shiftTable(body, 8, recordAt, shift)
		case "saio", "mvex":
			err = fmt.Errorf("%w: a clip in pieces or locked", ErrUnmarkable)
		}
		if err != nil {
			return err
		}
		boxes = boxes[size:]
	}
	return nil
}

func shiftTable(body []byte, width int, recordAt, shift int64) error {
	if len(body) < 8 || int64(binary.BigEndian.Uint32(body[4:]))*int64(width) != int64(len(body)-8) {
		return fmt.Errorf("%w: a clip whose chunk table is the wrong length", ErrUnmarkable)
	}
	for entry := body[8:]; len(entry) > 0; entry = entry[width:] {
		offset := uint64(binary.BigEndian.Uint32(entry))
		limit := uint64(math.MaxUint32)
		if width == 8 {
			offset, limit = binary.BigEndian.Uint64(entry), math.MaxInt64
		}
		if offset < uint64(recordAt) || offset > limit-uint64(shift) {
			return fmt.Errorf("%w: a clip with a chunk outside its data", ErrUnmarkable)
		}
		if width == 8 {
			binary.BigEndian.PutUint64(entry, offset+uint64(shift))
		} else {
			binary.BigEndian.PutUint32(entry, uint32(offset+uint64(shift)))
		}
	}
	return nil
}

func (m Marked) Size() int64 { return m.size }

func (m Marked) WriteFrom(w io.Writer, r io.Reader) error {
	if _, err := io.CopyN(w, r, m.recordAt); err != nil {
		return cutShort(err)
	}
	if _, err := w.Write(m.record); err != nil {
		return err
	}
	if _, err := io.CopyN(w, r, m.moovAt-m.recordAt); err != nil {
		return cutShort(err)
	}
	if _, err := io.CopyN(io.Discard, r, int64(len(m.moov))); err != nil {
		return cutShort(err)
	}
	if _, err := w.Write(m.moov); err != nil {
		return err
	}
	rest := m.size - int64(len(m.record)) - m.moovAt - int64(len(m.moov))
	_, err := io.CopyN(w, r, rest)
	return cutShort(err)
}
