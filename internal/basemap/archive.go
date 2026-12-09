// why: squares and fonts come from Morse's own bucket, so drawing a map tells no map company where anyone looks.
package basemap

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"sync"
	"time"
)

const (
	headerBytes = 127
	// why: the PMTiles v3 spec keeps the header and root directory within the first 16,384 bytes.
	firstRead     = 16_384
	maxDirBytes   = 4 << 20
	maxSquareRaw  = 2 << 20
	maxDepth      = 4
	headerTTL     = time.Hour
	leafCacheSize = 256
)

const (
	compressionNone = 1
	compressionGzip = 2
)

const (
	TileOther uint8 = 0
	TileMVT   uint8 = 1
)

var (
	ErrNoSquare  = errors.New("basemap: the archive holds no such square")
	ErrMalformed = errors.New("basemap: the archive is malformed")
)

type Reader interface {
	ReadSpan(ctx context.Context, offset, length int64) ([]byte, error)
}

type header struct {
	rootOffset, rootLength       uint64
	leavesOffset                 uint64
	dataOffset                   uint64
	internalCompression, squares uint8
	tileType                     uint8
	minZoom, maxZoom             uint8
}

type entry struct {
	id     uint64
	offset uint64
	length uint32
	run    uint32
}

type Archive struct {
	read     Reader
	tileType uint8
	now      func() time.Time

	mu     sync.Mutex
	head   *header
	root   []entry
	readAt time.Time
	leaves map[uint64][]entry
}

func NewArchive(read Reader, tileType uint8, now func() time.Time) *Archive {
	return &Archive{read: read, tileType: tileType, now: now, leaves: map[uint64][]entry{}}
}

func (a *Archive) Square(ctx context.Context, z uint8, x, y uint32) ([]byte, error) {
	raw, compression, err := a.stored(ctx, z, x, y)
	if err != nil {
		return nil, err
	}
	return decompress(raw, compression, maxSquareRaw)
}

// why: the device decompresses a place square itself, so the enclave hands on the stored gzip and never inflates it.
func (a *Archive) Gzipped(ctx context.Context, z uint8, x, y uint32) ([]byte, error) {
	raw, compression, err := a.stored(ctx, z, x, y)
	if err != nil {
		return nil, err
	}
	if compression != compressionGzip || len(raw) < 2 || raw[0] != 0x1f || raw[1] != 0x8b {
		return nil, ErrMalformed
	}
	return raw, nil
}

func (a *Archive) stored(ctx context.Context, z uint8, x, y uint32) ([]byte, uint8, error) {
	h, root, err := a.top(ctx)
	if err != nil {
		return nil, 0, err
	}
	if z < h.minZoom || z > h.maxZoom {
		return nil, 0, ErrNoSquare
	}
	id := SquareID(z, x, y)
	dir := root
	for depth := 0; depth < maxDepth; depth++ {
		e, ok := find(dir, id)
		if !ok {
			return nil, 0, ErrNoSquare
		}
		if e.run > 0 {
			raw, err := a.square(ctx, h, e)
			return raw, h.squares, err
		}
		at, ok := within(h.leavesOffset, e.offset)
		if !ok {
			return nil, 0, ErrMalformed
		}
		if dir, err = a.leaf(ctx, h, uint64(at), e.length); err != nil {
			return nil, 0, err
		}
	}
	return nil, 0, ErrMalformed
}

func (a *Archive) square(ctx context.Context, h *header, e entry) ([]byte, error) {
	if e.length == 0 || e.length > maxSquareRaw {
		return nil, ErrMalformed
	}
	at, ok := within(h.dataOffset, e.offset)
	if !ok {
		return nil, ErrMalformed
	}
	return a.read.ReadSpan(ctx, at, int64(e.length))
}

func (a *Archive) top(ctx context.Context) (*header, []entry, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.head != nil && a.now().Sub(a.readAt) < headerTTL {
		return a.head, a.root, nil
	}
	first, err := a.read.ReadSpan(ctx, 0, firstRead)
	if err != nil {
		return nil, nil, err
	}
	h, err := parseHeader(first, a.tileType)
	if err != nil {
		return nil, nil, err
	}
	if h.rootOffset > uint64(len(first)) || h.rootLength > uint64(len(first))-h.rootOffset {
		return nil, nil, ErrMalformed
	}
	root, err := parseDirectory(first[h.rootOffset:h.rootOffset+h.rootLength], h.internalCompression)
	if err != nil {
		return nil, nil, err
	}
	// why: an archive replaced in the bucket moves every offset, so the leaves read from the old one go with it.
	a.head, a.root, a.readAt, a.leaves = h, root, a.now(), map[uint64][]entry{}
	return h, root, nil
}

func (a *Archive) leaf(ctx context.Context, h *header, offset uint64, length uint32) ([]entry, error) {
	a.mu.Lock()
	dir, ok := a.leaves[offset]
	current := a.head == h
	a.mu.Unlock()
	if ok && current {
		return dir, nil
	}
	if length == 0 || length > maxDirBytes {
		return nil, ErrMalformed
	}
	raw, err := a.read.ReadSpan(ctx, int64(offset), int64(length))
	if err != nil {
		return nil, err
	}
	if dir, err = parseDirectory(raw, h.internalCompression); err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	// why: the archive may have been read afresh while this leaf was read, and its offsets belong to the old one.
	if a.head != h {
		return dir, nil
	}
	if len(a.leaves) >= leafCacheSize {
		for k := range a.leaves {
			delete(a.leaves, k)
			break
		}
	}
	a.leaves[offset] = dir
	return dir, nil
}

func within(base, offset uint64) (int64, bool) {
	at := base + offset
	return int64(at), at >= base && at <= math.MaxInt64
}

func parseHeader(b []byte, tileType uint8) (*header, error) {
	if len(b) < headerBytes || string(b[:7]) != "PMTiles" || b[7] != 3 {
		return nil, ErrMalformed
	}
	le := binary.LittleEndian
	h := &header{
		rootOffset: le.Uint64(b[8:]), rootLength: le.Uint64(b[16:]),
		leavesOffset: le.Uint64(b[40:]), dataOffset: le.Uint64(b[56:]),
		internalCompression: b[97], squares: b[98], tileType: b[99], minZoom: b[100], maxZoom: b[101],
	}
	if h.tileType != tileType || h.maxZoom < h.minZoom || h.maxZoom > 30 {
		return nil, ErrMalformed
	}
	return h, nil
}

func decompress(raw []byte, compression uint8, max int64) ([]byte, error) {
	switch compression {
	case compressionNone:
		return raw, nil
	case compressionGzip:
		r, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, ErrMalformed
		}
		out, err := io.ReadAll(io.LimitReader(r, max+1))
		if err != nil || int64(len(out)) > max {
			return nil, ErrMalformed
		}
		return out, nil
	}
	return nil, ErrMalformed
}

func parseDirectory(raw []byte, compression uint8) ([]entry, error) {
	b, err := decompress(raw, compression, maxDirBytes*4)
	if err != nil {
		return nil, err
	}
	r := bytes.NewReader(b)
	n, err := binary.ReadUvarint(r)
	// why: each entry takes at least four bytes, so a count above that is a corrupt archive, not a reason to allocate.
	if err != nil || n == 0 || n > uint64(len(b))/4 {
		return nil, ErrMalformed
	}
	es := make([]entry, n)
	var id uint64
	err = column(r, es, 1<<64-1, func(e *entry, d uint64) { id += d; e.id = id })
	if err == nil {
		err = column(r, es, 1<<32-1, func(e *entry, v uint64) { e.run = uint32(v) })
	}
	if err == nil {
		err = column(r, es, 1<<32-1, func(e *entry, v uint64) { e.length = uint32(v) })
	}
	if err != nil {
		return nil, err
	}
	for i := range es {
		v, err := binary.ReadUvarint(r)
		if err != nil {
			return nil, ErrMalformed
		}
		// why: PMTiles v3 writes 0 for an entry that starts where the one before ends, else its offset plus one.
		if v == 0 && i > 0 {
			es[i].offset = es[i-1].offset + uint64(es[i-1].length)
		} else if v == 0 {
			return nil, ErrMalformed
		} else {
			es[i].offset = v - 1
		}
	}
	return es, nil
}

func column(r *bytes.Reader, es []entry, most uint64, set func(*entry, uint64)) error {
	for i := range es {
		v, err := binary.ReadUvarint(r)
		if err != nil || v > most {
			return ErrMalformed
		}
		set(&es[i], v)
	}
	return nil
}

func find(es []entry, id uint64) (entry, bool) {
	lo, hi := 0, len(es)-1
	for lo <= hi {
		mid := (lo + hi) / 2
		switch {
		case es[mid].id < id:
			lo = mid + 1
		case es[mid].id > id:
			hi = mid - 1
		default:
			return es[mid], true
		}
	}
	if hi < 0 {
		return entry{}, false
	}
	e := es[hi]
	if e.run == 0 || id-e.id < uint64(e.run) {
		return e, true
	}
	return entry{}, false
}

// why: PMTiles v3 numbers every square of the lower zooms first, then along a Hilbert curve over its own zoom.
func SquareID(z uint8, x, y uint32) uint64 {
	acc := (uint64(1)<<(2*uint64(z)) - 1) / 3
	for s := uint64(1) << z >> 1; s > 0; s >>= 1 {
		rx, ry := uint64(x)&s, uint64(y)&s
		acc += s * ((3 * rx) ^ ry)
		if ry == 0 {
			if rx != 0 {
				x, y = uint32(s-1)-x, uint32(s-1)-y
			}
			x, y = y, x
		}
	}
	return acc
}
