package chat

import (
	"encoding/json"
	"strings"

	"morse/backend/internal/dataurl"
)

func (p Part) VideoURL() json.RawMessage { return p.fields["video_url"] }

func (r *Request) HasVideo() bool {
	if r.summary.valid {
		return r.summary.hasVideo
	}
	msgs, err := r.Messages()
	if err != nil {
		return false
	}
	for _, m := range msgs {
		for _, p := range m.Parts() {
			if p.Type == "video_url" || p.VideoURL() != nil {
				return true
			}
		}
	}
	return false
}

func (r *Request) Videos() (count, maxBytes int, err error) {
	if !r.HasVideo() {
		return 0, 0, nil
	}
	msgs, err := r.Messages()
	if err != nil {
		return 0, 0, err
	}
	for _, m := range msgs {
		for _, p := range m.Parts() {
			if p.Type != "video_url" && p.VideoURL() == nil {
				continue
			}
			count++
			if size := videoRefBytes(p.VideoURL()); size > maxBytes {
				maxBytes = size
			}
		}
	}
	return count, maxBytes, nil
}

func videoRefBytes(ref json.RawMessage) int {
	if len(ref) == 0 {
		return 0
	}
	rawURL := PartURL(ref)
	if u, err := dataurl.Parse(rawURL); err == nil {
		return u.DecodedLen()
	}
	if _, payload, ok := strings.Cut(rawURL, ","); ok {
		return len(payload)
	}
	return len(rawURL)
}

type BadImage struct {
	Message   int
	Part      int
	MediaType string
}

func (r *Request) UnsupportedImage() (BadImage, bool, error) {
	if !r.HasImage() {
		return BadImage{}, false, nil
	}
	msgs, err := r.Messages()
	if err != nil {
		return BadImage{}, false, err
	}
	for i, m := range msgs {
		for j, p := range m.Parts() {
			if p.Type != "image_url" && p.ImageURL() == nil {
				continue
			}
			mediaType, ok := dataurl.CheckImageDataURL(PartURL(p.ImageURL()))
			if !ok {
				return BadImage{Message: i, Part: j, MediaType: mediaType}, true, nil
			}
		}
	}
	return BadImage{}, false, nil
}
