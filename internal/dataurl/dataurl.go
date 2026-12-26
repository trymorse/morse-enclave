package dataurl

import (
	"errors"
	"strings"

	"morse/backend/internal/apierr"
)

type URL struct {
	MediaType string
	Base64    string
}

func (u URL) String() string { return "data:" + u.MediaType + ";base64," + u.Base64 }

func (u URL) DecodedLen() int {
	n := len(u.Base64)
	if n == 0 {
		return 0
	}
	pad := 0
	for pad < 2 && n-pad > 0 && u.Base64[n-1-pad] == '=' {
		pad++
	}
	return max((n*3)/4-pad, 0)
}

var errNotBase64 = errors.New("dataurl: data URL does not carry base64 media")

func Parse(url string) (URL, error) {
	const scheme = "data:"
	if len(url) < len(scheme) || !strings.EqualFold(url[:len(scheme)], scheme) {
		return URL{}, apierr.ErrRemoteMedia
	}
	header, payload, ok := strings.Cut(url[len(scheme):], ",")
	mediaType, encoding, _ := strings.Cut(header, ";")
	if !ok || !strings.EqualFold(encoding, "base64") || payload == "" {
		return URL{}, errNotBase64
	}
	return URL{MediaType: strings.ToLower(mediaType), Base64: payload}, nil
}

func IsSupportedImageMediaType(mediaType string) bool {
	switch strings.ToLower(strings.TrimSpace(mediaType)) {
	case "image/png", "image/jpeg", "image/webp", "image/gif":
		return true
	}
	return false
}

func CheckImageDataURL(rawURL string) (mediaType string, ok bool) {
	if u, err := Parse(rawURL); err == nil {
		return u.MediaType, IsSupportedImageMediaType(u.MediaType)
	}
	const scheme = "data:"
	if len(rawURL) < len(scheme) || !strings.EqualFold(rawURL[:len(scheme)], scheme) {
		return "", false
	}
	header, _, _ := strings.Cut(rawURL[len(scheme):], ",")
	mt, _, _ := strings.Cut(header, ";")
	return strings.ToLower(strings.TrimSpace(mt)), false
}
