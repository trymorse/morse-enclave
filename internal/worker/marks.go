package worker

import (
	"context"
	"errors"
	"io"
	"time"

	"morse/backend/internal/aimark"
	"morse/backend/internal/media"
	"morse/backend/internal/speech"
)

// why: a clip sends no byte until it was read once to sign it, and the web app gives up on one that sends none for 30
// seconds, the phone app after a minute. A clip that can't start in this time goes out unmarked rather than not at all.
const markedClipStarts = 20 * time.Second

var errMarkLate = errors.New("worker: the clip took too long to read to be marked")

// why: a result that can't take the mark was still paid for, so it is sent as it came and the log names its route.
func (w *InProcess) reportUnmarked(route string, err error) {
	if err != nil && !errors.Is(err, aimark.ErrSigned) {
		w.reports.Unmarked(route)
	}
}

func (w *InProcess) markImages(req *media.ImageRequest, images []media.Image) []media.Image {
	source := aimark.Generated
	if len(req.ReferenceImages()) > 0 {
		source = aimark.Edited
	}
	marked := make([]media.Image, len(images))
	for i, image := range images {
		var err error
		marked[i], err = image.Marked(func(data []byte) ([]byte, error) { return w.marks.Image(data, source) })
		w.reportUnmarked(req.Model, err)
	}
	return marked
}

func (w *InProcess) markSpeech(route string, spoken speech.Audio) speech.Audio {
	marked, err := w.marks.Speech(spoken.Bytes())
	if err != nil {
		w.reportUnmarked(route, err)
		return spoken
	}
	return speech.NewAudio(marked)
}

func (w *InProcess) readToMark(ctx context.Context, route string, body io.Reader) aimark.Reading {
	read := w.marks.Clip(body)
	if ctx.Err() != nil {
		return read
	}
	switch read := read.(type) {
	case aimark.Marked:
	case aimark.Resume:
		w.reportUnmarked(route, read.Why)
	case aimark.Reread:
		w.reportUnmarked(route, read.Why)
	}
	return read
}

func sendRead(rw *replyWriter, read aimark.Reading, again io.Reader, size int64) Measured {
	marked, ok := read.(aimark.Marked)
	if !ok {
		return copyClip(rw, again, size)
	}
	clipHeaders(rw, marked.Size())
	return Measured{Served: true, Downloaded: marked.WriteFrom(rw, again) == nil}
}
