package worker

import (
	"fmt"
	"net/http"
	"slices"

	"morse/backend/internal/apierr"
	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
)

// readingImages keeps the routes whose model reads images when a key's chat sends one, and refuses the chat, naming
// what the model reads, when none does: its host would refuse the image in words that name neither, or drop it.
func readingImages(req *chat.Request) narrowing {
	return keeping("images", sendsImage(req), func(r chatRoute) bool { return r.Inputs.Reads(catalog.ModalityImage) }, func(routes []chatRoute) error {
		return apierr.Invalid(http.StatusBadRequest, "unsupported_input",
			fmt.Sprintf("This request's messages carry an image, and %s reads %s only (its input_modalities in GET /v1/models). Send the request without image parts, or to a model whose input_modalities include image.", req.Model, routes[0].Inputs)).Naming("messages")
	})
}

// why: upstream hosts reject non-image payloads in image_url parts with 500 or vague 400s,
// so refuse unsupported image media types before dialing any host.
func admittingImages(req *chat.Request) narrowing {
	return strictNarrowing{name: "image media type", keep: func(routes []chatRoute) ([]chatRoute, error) {
		if !sendsImage(req) {
			return routes, nil
		}
		bad, found, err := req.UnsupportedImage()
		if err != nil {
			return nil, contentRefusal(err)
		}
		if !found {
			return routes, nil
		}
		param := fmt.Sprintf("messages[%d].content[%d].image_url", bad.Message, bad.Part)
		what := "an unsupported or non-base64 data URL"
		if bad.MediaType != "" {
			what = bad.MediaType
		}
		return nil, apierr.Invalid(http.StatusBadRequest, "unsupported_input",
			fmt.Sprintf("Image part %s carries %s, which is not a supported image type. Send a base64 data URL with image/png, image/jpeg, image/webp, or image/gif.", param, what)).Naming(param)
	}}
}

func modelReadsVideo(name chatName) bool {
	return slices.ContainsFunc(name.named, func(r chatRoute) bool { return r.Inputs.Reads(catalog.ModalityVideo) }) ||
		slices.ContainsFunc(name.plaintext, func(r chatRoute) bool { return r.Inputs.Reads(catalog.ModalityVideo) })
}

func readingVideo(name chatName, req *chat.Request) narrowing {
	return keeping("video", sendsVideo(req), func(r chatRoute) bool { return r.Inputs.Reads(catalog.ModalityVideo) }, func(routes []chatRoute) error {
		if !modelReadsVideo(name) {
			return apierr.Invalid(http.StatusBadRequest, "unsupported_input",
				fmt.Sprintf("This request's messages carry a video clip, and %s reads %s only (its input_modalities in GET /v1/models). Send the request without video parts, or to a model whose input_modalities include video.", req.Model, routes[0].Inputs)).Naming("messages")
		}
		return apierr.Invalid(http.StatusBadRequest, "unsupported_input",
			fmt.Sprintf("This request's messages carry a video clip, and no eligible endpoint for %s reads video (its input_modalities in GET /v1/models). Send the request without video parts, or allow an endpoint whose input_modalities include video.", req.Model)).Naming("messages")
	})
}

func filterVideoRoutes(routes []chatRoute, clips, maxBytes int) ([]chatRoute, int, int) {
	var maxAllowedClips, maxAllowedBytes int
	kept := make([]chatRoute, 0, len(routes))
	for _, r := range routes {
		if !r.Video.Declared() {
			kept = append(kept, r)
			continue
		}
		maxAllowedClips = max(maxAllowedClips, r.Video.MaxClips)
		maxAllowedBytes = max(maxAllowedBytes, r.Video.MaxBytes)
		if clips <= r.Video.MaxClips && maxBytes <= r.Video.MaxBytes {
			kept = append(kept, r)
		}
	}
	return kept, maxAllowedClips, maxAllowedBytes
}

func admittingVideo(req *chat.Request) narrowing {
	return strictNarrowing{name: "video terms", keep: func(routes []chatRoute) ([]chatRoute, error) {
		if !sendsVideo(req) || !slices.ContainsFunc(routes, func(r chatRoute) bool { return r.Video.Declared() }) {
			return routes, nil
		}
		clips, maxBytes, err := req.Videos()
		if err != nil {
			return nil, contentRefusal(err)
		}
		kept, maxAllowedClips, maxAllowedBytes := filterVideoRoutes(routes, clips, maxBytes)
		if len(kept) > 0 {
			return kept, nil
		}
		if clips > maxAllowedClips {
			return nil, apierr.Invalid(http.StatusBadRequest, "too_many_videos",
				fmt.Sprintf("This request carries %d video clips, and %s accepts at most %d per request.", clips, req.Model, maxAllowedClips)).Naming("messages")
		}
		return nil, apierr.Invalid(http.StatusBadRequest, "video_too_large",
			fmt.Sprintf("A video clip in this request is %d bytes, and %s accepts clips up to %d bytes.", maxBytes, req.Model, maxAllowedBytes)).Naming("messages")
	}}
}

func maxVideoTokensPerClip(routes []chatRoute) int {
	most := 0
	for _, r := range routes {
		if r.Video.Declared() {
			most = max(most, r.Video.MaxTokensPerClip)
		}
	}
	return most
}
