package dataurl_test

import (
	"errors"
	"math/rand/v2"
	"strings"
	"testing"

	"morse/backend/internal/apierr"
	"morse/backend/internal/dataurl"
)

type seededURL struct {
	scheme, mediaType, encoding, payload string
	comma                                bool
}

func (u seededURL) String() string {
	s := u.scheme + u.mediaType + u.encoding
	if u.comma {
		s += "," + u.payload
	}
	return s
}

func TestSeededDataURLsParseOnlyAsInlineBase64Media(t *testing.T) {
	rng := rand.New(rand.NewPCG(4272, 31))
	pick := func(options ...string) string { return options[rng.IntN(len(options))] }
	for i := range 2000 {
		u := seededURL{
			scheme:    pick("data:", "DATA:", "Data:", "https://example.com/a.png?", "dat"),
			mediaType: pick("image/png", "IMAGE/JPEG", "application/pdf", ""),
			encoding:  pick(";base64", ";BASE64", ";charset=utf-8", ";charset=utf-8;base64", ""),
			payload:   pick("iVBORw0KGgo=", "JVBERi0xLjQ=", ""),
			comma:     rng.IntN(4) > 0,
		}
		got, err := dataurl.Parse(u.String())
		inline := strings.EqualFold(u.scheme, "data:")
		base64 := strings.EqualFold(u.encoding, ";base64") && u.comma && u.payload != ""
		switch {
		case !inline:
			if !errors.Is(err, apierr.ErrRemoteMedia) {
				t.Fatalf("seed %d: %q gave %+v, %v, want remote media refused", i, u, got, err)
			}
		case !base64:
			if err == nil || errors.Is(err, apierr.ErrRemoteMedia) {
				t.Fatalf("seed %d: %q gave %+v, %v, want refused as not base64", i, u, got, err)
			}
		default:
			want := "data:" + strings.ToLower(u.mediaType) + ";base64," + u.payload
			if err != nil || got.Base64 != u.payload || got.String() != want {
				t.Fatalf("seed %d: %q gave %+v (%q), %v, want %q", i, u, got, got.String(), err, want)
			}
		}
	}
}
