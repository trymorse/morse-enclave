package sse

import (
	"bufio"
	"bytes"
	"errors"
	"io"

	"morse/backend/internal/capped"
)

var (
	ErrTruncated = errors.New("sse: the stream ended before its terminal event")
	ErrTooLarge  = errors.New("sse: an event exceeds the size limit")
	errDone      = errors.New("sse: the terminal event")
)

const maxPlainBody = 64 << 10

// why: a vendor asked to stream can answer 200 with a plain JSON error instead of SSE frames; keeping a small
// non-SSE body lets callers tell that refusal from a cut stream while ErrTruncated checks still match.
type PlainBodyError struct {
	Body []byte
}

func (PlainBodyError) Error() string { return ErrTruncated.Error() }

func (PlainBodyError) Unwrap() error { return ErrTruncated }

type plainState uint8

const (
	plainWaiting plainState = iota
	plainReading
	plainDropped
)

type plainSniffer struct {
	r     io.Reader
	cap   int
	buf   []byte
	state plainState
}

func (s *plainSniffer) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if n > 0 {
		s.observe(p[:n])
	}
	return n, err
}

func (s *plainSniffer) observe(chunk []byte) {
	switch s.state {
	case plainDropped:
		return
	case plainWaiting:
		trimmed := bytes.TrimLeft(chunk, " \t\r\n")
		if len(trimmed) == 0 {
			return
		}
		if trimmed[0] != '{' && trimmed[0] != '[' {
			s.drop()
			return
		}
		s.state = plainReading
		chunk = trimmed
	case plainReading:
	}
	if len(s.buf)+len(chunk) > s.cap {
		s.drop()
		return
	}
	s.buf = append(s.buf, chunk...)
}

func (s *plainSniffer) drop() {
	s.buf, s.state = nil, plainDropped
}

func (s *plainSniffer) body() []byte {
	if s.state != plainReading || len(s.buf) == 0 {
		return nil
	}
	return s.buf
}

type Oversize uint8

const (
	Refuse Oversize = iota
	Clip
)

var dataField = []byte("data:")

const fieldPrefix = len("data: ")

// A Frame is a run of the stream as it came. While no event is open it is one line, a comment or a blank; a
// data line opens an event, which then runs through the blank line that ends it or the end of the stream.
type Frame struct {
	Raw  []byte
	Data []byte // the event's data lines joined by newline; nil for a frame without one
	// Opaque reports that Raw holds what Data does not show: a field other than data, or a CR inside a line,
	// which a client's parser ends the line at and this reader does not.
	Opaque bool
}

// Frames hands each frame to each and reads on until the stream ends or each refuses. Under Refuse a frame
// past limit ends the stream with ErrTooLarge before any of it is handed over; under Clip its Raw and Data are
// cut just past the limit. The frame is each's only until it returns.
func Frames(r io.Reader, limit int, oversize Oversize, each func(Frame) error) error {
	return frames(r, limit, oversize, true, each)
}

func frames(r io.Reader, limit int, oversize Oversize, raw bool, each func(Frame) error) error {
	lines := bufio.NewReaderSize(r, 64<<10)
	var f Frame
	var line []byte
	data := []byte{}
	pending := false
	for {
		read := 0
		var err error
		for {
			var piece []byte
			piece, err = lines.ReadSlice('\n')
			read += len(piece)
			line = capped.Append(line, piece, limit+fieldPrefix)
			if raw {
				if f.Raw = capped.Append(f.Raw, piece, limit); len(f.Raw) > limit && oversize == Refuse {
					return ErrTooLarge
				}
			}
			if err != bufio.ErrBufferFull {
				break
			}
		}
		if err != nil && err != io.EOF {
			return err
		}
		if read > 0 {
			line = bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
			value, isData := bytes.CutPrefix(line, dataField)
			blank := len(line) == 0
			if bytes.IndexByte(line, '\r') >= 0 || !blank && !isData && line[0] != ':' {
				f.Opaque = true
			}
			if isData {
				if pending {
					data = append(data, '\n')
				}
				value, _ = bytes.CutPrefix(value, []byte(" "))
				data, pending = capped.Append(data, value, limit), true
				if !raw && len(data) > limit && oversize == Refuse {
					return ErrTooLarge
				}
				f.Data = data
			}
			line = line[:0]
			if !pending || blank {
				if err := each(f); err != nil {
					return err
				}
				f, data, pending = Frame{Raw: f.Raw[:0]}, data[:0], false
			}
		}
		if err == io.EOF {
			break
		}
	}
	if pending {
		return each(f)
	}
	return nil
}

func Each(r io.Reader, limit int, oversize Oversize, each func(data []byte) (done bool, err error)) error {
	sawData := false
	sniff := &plainSniffer{r: r, cap: min(limit, maxPlainBody)}
	err := frames(sniff, limit, oversize, false, func(f Frame) error {
		if f.Data == nil {
			return nil
		}
		sawData = true
		sniff.drop()
		done, err := each(f.Data)
		if done && err == nil {
			return errDone
		}
		return err
	})
	switch {
	case err == nil:
		if body := sniff.body(); !sawData && len(body) > 0 {
			return PlainBodyError{Body: body}
		}
		return ErrTruncated
	case errors.Is(err, errDone):
		return nil
	}
	return err
}
