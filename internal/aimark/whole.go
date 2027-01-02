package aimark

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"net/http"
)

type embed func(record []byte) (file []byte, left span)

// why: the record names where it sits and how long it is, and those numbers' own size can change its length, so it is
// placed until they agree. A few rounds always settle it, since each number has five sizes at most.
const placings = 8

func (s *Signer) bind(source Source, into embed) ([]byte, error) {
	n := newNames()
	unhashed := make([]byte, sha256.Size)
	var left span
	for range placings {
		record, err := s.record(n, source, dataHash{Exclusions: []span{left}, Algorithm: hashAlgorithm, Hash: unhashed, Pad: []byte{}})
		if err != nil {
			return nil, err
		}
		file, at := into(record)
		if at != left {
			left = at
			continue
		}
		sum := sha256.New()
		sum.Write(file[:left.Start])
		sum.Write(file[left.Start+left.Length:])
		record, err = s.record(n, source, dataHash{Exclusions: []span{left}, Algorithm: hashAlgorithm, Hash: sum.Sum(nil), Pad: []byte{}})
		if err != nil {
			return nil, err
		}
		file, _ = into(record)
		return file, nil
	}
	return nil, fmt.Errorf("%w: its record's place did not settle", ErrUnmarkable)
}

func (s *Signer) Image(data []byte, source Source) ([]byte, error) {
	switch http.DetectContentType(data) {
	case "image/png":
		return s.png(data, source)
	case "image/jpeg":
		return s.jpeg(data, source)
	case "image/webp":
		return s.webp(data, source)
	}
	return nil, fmt.Errorf("%w: not a PNG, JPEG or WebP picture", ErrUnmarkable)
}

const pngHeaderEnd = 8 + 12 + 13

func (s *Signer) png(data []byte, source Source) ([]byte, error) {
	if len(data) < pngHeaderEnd || string(data[12:16]) != "IHDR" {
		return nil, fmt.Errorf("%w: a PNG without its header chunk", ErrUnmarkable)
	}
	return s.bind(source, func(record []byte) ([]byte, span) {
		chunk := binary.BigEndian.AppendUint32(nil, uint32(len(record)))
		chunk = append(append(chunk, "caBX"...), record...)
		chunk = binary.BigEndian.AppendUint32(chunk, crc32.ChecksumIEEE(chunk[4:]))
		return insert(data, pngHeaderEnd, chunk), span{Start: pngHeaderEnd, Length: len(chunk)}
	})
}

const maxJPEGSegment = 1<<16 - 1

// why: readers expect the JFIF segment first, so the record follows it.
func (s *Signer) jpeg(data []byte, source Source) ([]byte, error) {
	at := 2
	for len(data)-at >= 4 && data[at] == 0xff && data[at+1] == 0xe0 {
		at += 2 + int(binary.BigEndian.Uint16(data[at+2:]))
	}
	if at >= len(data) {
		return nil, fmt.Errorf("%w: a JPEG that ends in its first segments", ErrUnmarkable)
	}
	return s.bind(source, func(record []byte) ([]byte, span) {
		// why: C2PA 2.4 section A.3.1 opens the segment with "JP", box instance 1 and packet 1.
		body := append([]byte{'J', 'P', 0, 1, 0, 0, 0, 1}, record...)
		if len(body)+2 > maxJPEGSegment {
			panic("aimark: a record too long for one JPEG segment")
		}
		segment := append(binary.BigEndian.AppendUint16([]byte{0xff, 0xeb}, uint16(len(body)+2)), body...)
		return insert(data, at, segment), span{Start: at, Length: len(segment)}
	})
}

func (s *Signer) webp(data []byte, source Source) ([]byte, error) {
	if len(data) < 12 || len(data)%2 != 0 || int(binary.LittleEndian.Uint32(data[4:])) != len(data)-8 {
		return nil, fmt.Errorf("%w: a WebP whose length is wrong", ErrUnmarkable)
	}
	return s.bind(source, func(record []byte) ([]byte, span) {
		chunk := binary.LittleEndian.AppendUint32([]byte("C2PA"), uint32(len(record)))
		chunk = append(chunk, record...)
		if len(record)%2 == 1 {
			chunk = append(chunk, 0)
		}
		file := insert(data, len(data), chunk)
		binary.LittleEndian.PutUint32(file[4:], uint32(len(file)-8))
		return file, span{Start: len(data), Length: len(chunk)}
	})
}

func insert(data []byte, at int, part []byte) []byte {
	out := make([]byte, 0, len(data)+len(part))
	out = append(append(out, data[:at]...), part...)
	return append(out, data[at:]...)
}

const (
	id3Header = 10
	id3Footer = 0x10
)

func (s *Signer) Speech(data []byte) ([]byte, error) {
	sound := data
	for len(sound) >= id3Header && string(sound[:3]) == "ID3" {
		size := id3Header + unsyncsafe(sound[6:10])
		if sound[5]&id3Footer != 0 {
			size += id3Header
		}
		if size > len(sound) {
			return nil, fmt.Errorf("%w: an MP3 that ends inside its tag", ErrUnmarkable)
		}
		if bytes.Contains(sound[:size], []byte("jumdc2pa")) {
			return data, nil
		}
		sound = sound[size:]
	}
	if len(sound) < 2 || sound[0] != 0xff || sound[1]&0xe0 != 0xe0 {
		return nil, fmt.Errorf("%w: not an MP3", ErrUnmarkable)
	}
	return s.bind(Generated, func(record []byte) ([]byte, span) {
		object := append([]byte("\x00application/c2pa\x00\x00\x00"), record...)
		frame := binary.BigEndian.AppendUint32([]byte("GEOB"), uint32(len(object)))
		frame = append(append(frame, 0, 0), object...)
		tag := append([]byte{'I', 'D', '3', 3, 0, 0}, syncsafe(len(frame))...)
		tag = append(tag, frame...)
		return insert(sound, 0, tag), span{Start: len(tag) - len(record), Length: len(record)}
	})
}

func syncsafe(n int) []byte {
	return []byte{byte(n >> 21 & 0x7f), byte(n >> 14 & 0x7f), byte(n >> 7 & 0x7f), byte(n & 0x7f)}
}

func unsyncsafe(b []byte) int {
	return int(b[0]&0x7f)<<21 | int(b[1]&0x7f)<<14 | int(b[2]&0x7f)<<7 | int(b[3]&0x7f)
}
