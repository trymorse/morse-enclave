package gemini

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"morse/backend/internal/apierr"
	"morse/backend/internal/billing/money"
	"morse/backend/internal/completions"
	"morse/backend/internal/jsonx"
	"morse/backend/internal/media"
	"morse/backend/internal/sse"
	"morse/backend/internal/upstream"
)

const modalityImage = "IMAGE"

// rates are Google's list prices in micros per million tokens: the prompt, text and thinking out, and image out.
type rates struct{ prompt, text, image money.Micros }

type imageModel struct {
	media.ImageSpec
	rates rates
}

// why: https://ai.google.dev/gemini-api/docs/pricing (2026-11-19): an image is 1,120 tokens at 1K and 2K and 2,000 at 4K
// on Pro, 1,120, 1,680, and 2,520 on Nano Banana 2, and 1,120 at 1K on Lite. generationConfig.seed exists, but Google's
// image guide never says it steers an image.
var imageModels = map[string]imageModel{
	"gemini-3-pro-image":          {ImageSpec: media.NanoBananaPro, rates: rates{prompt: 2_000_000, text: 12_000_000, image: 120_000_000}},
	"gemini-3.1-flash-image":      {ImageSpec: media.NanoBanana2, rates: rates{prompt: 500_000, text: 3_000_000, image: 60_000_000}},
	"gemini-3.1-flash-lite-image": {ImageSpec: media.NanoBanana2Lite, rates: rates{prompt: 250_000, text: 1_500_000, image: 30_000_000}},
	"gemini-nano-banana-2.1":      {ImageSpec: media.NanoBanana21, rates: rates{prompt: 1_500_000, text: 7_500_000, image: 30_000_000}},
	"gemini-nano-banana-3":        {ImageSpec: media.NanoBanana3, rates: rates{prompt: 1_500_000, text: 7_500_000, image: 30_000_000}},
}

type Images struct {
	vendor upstream.Endpoint
	imageModel
	model string
}

func NewImages(baseURL, apiKey, model string, client *http.Client) (*Images, error) {
	info, err := media.Lookup(imageModels, media.ImageModel, model, "gemini")
	if err != nil {
		return nil, err
	}
	return &Images{vendor: endpoint(baseURL, apiKey, client), imageModel: info, model: model}, nil
}

type imageConfig struct {
	AspectRatio string `json:"aspectRatio"`
	ImageSize   string `json:"imageSize"`
}

func imageBody(req *media.ImageRequest) []byte {
	parts := []part{{Text: req.Prompt()}}
	for _, image := range req.ReferenceImages() {
		parts = append(parts, part{InlineData: &blob{MIMEType: image.MediaType, Data: image.Base64}})
	}
	return jsonx.Encode(request{
		Contents: []content{{Role: roleUser, Parts: parts}},
		GenerationConfig: generationConfig{
			ResponseModalities: []string{modalityImage},
			ImageConfig:        &imageConfig{AspectRatio: req.Size.AspectRatio, ImageSize: strings.ToUpper(req.Size.Resolution)},
		},
	})
}

// Gemini makes one image a request, so n images are n requests at once.
func (p *Images) GenerateImages(ctx context.Context, req *media.ImageRequest) (media.Images, error) {
	body := imageBody(req)
	runs := make([]media.Images, req.N)
	errs := make([]error, req.N)
	var wg sync.WaitGroup
	for i := range runs {
		wg.Go(func() { runs[i], errs[i] = p.generate(ctx, body) })
	}
	wg.Wait()
	var out media.Images
	for _, r := range runs {
		out.Add(r)
	}
	return out.Partial(req.N, cmp.Or(errs...))
}

// The stream sends the reply's headers before the image is drawn, which can take Pro past the proxy's
// two-minute wait for a vendor's headers.
func (p *Images) generate(ctx context.Context, body []byte) (media.Images, error) {
	resp, err := p.vendor.Open(ctx, upstream.Request{Method: http.MethodPost, Path: streamPath(p.model), Header: http.Header{"Accept": {streamAccept}}, Body: body})
	if err != nil {
		return media.Images{}, err
	}
	defer resp.Body.Close()
	var d drawing
	err = sse.Each(resp.Body, media.MaxImagesBody, sse.Refuse, func(data []byte) (bool, error) {
		var e streamChunk
		if err := json.Unmarshal(data, &e); err != nil {
			return false, upstream.ErrMalformed
		}
		return false, d.chunk(e)
	})
	out, err := d.result(p.rates, err)
	if len(out.List) == 0 && err != nil {
		reason, namesBlock := d.why(err)
		err = media.EmptyReply{Host: p.vendor.Host(), Reason: reason, NamesBlock: namesBlock, Err: err}
	}
	return out, err
}

type drawing struct {
	out           media.Images
	usage         *usageWire
	ended         bool
	refused       bool
	finish, block string
	errored       *vendorError
}

func (d *drawing) chunk(e streamChunk) error {
	d.usage = cmp.Or(e.UsageMetadata, d.usage)
	if len(e.Candidates) > 0 && e.Candidates[0].FinishReason != "" {
		d.finish = e.Candidates[0].FinishReason
	}
	if e.PromptFeedback != nil && e.PromptFeedback.BlockReason != "" {
		d.block = e.PromptFeedback.BlockReason
	}
	if e.Error != nil {
		d.errored = e.Error
		return e.Error.refusal()
	}
	if finish, ended := e.end(); ended {
		d.ended, d.refused = true, d.refused || finish == completions.FinishContentFilter
	}
	for _, p := range e.parts() {
		if p.InlineData == nil || p.Thought || !strings.HasPrefix(p.InlineData.MIMEType, "image/") {
			continue
		}
		img, err := media.NewImage(p.InlineData.Data)
		if err != nil {
			return err
		}
		d.out.List = append(d.out.List, img)
	}
	return nil
}

func (d *drawing) result(r rates, err error) (media.Images, error) {
	if d.ended && errors.Is(err, sse.ErrTruncated) {
		err = nil
	}
	d.out.Cost = r.cost(d.usage)
	switch {
	case len(d.out.List) > 0:
		d.out.Cost = d.out.Cost.Delivered()
	case d.refused && d.errored == nil:
		err = apierr.ErrContentFilter
	// why: Google calls IMAGE_OTHER a miscellaneous stop, so it is neither a refusal, which the apps take to mean the same
	// prompt fails again, nor the vendor's failure.
	case err == nil && (d.finish == "IMAGE_OTHER" || d.finish == "NO_IMAGE"):
		err = apierr.ErrNoImage
	case err == nil:
		err = media.ErrNoImages
	}
	return d.out, err
}

// why: Google adds finish reasons that name a block, so one missing here counts as a block. PUP_LIMITED_DISABLED is about
// the account that holds the key, not the prompt (https://ai.google.dev/api/generate-content#FinishReason).
var finishesNamingNoBlock = []string{
	"STOP", "MAX_TOKENS", "OTHER", "IMAGE_OTHER", "NO_IMAGE", "CONTINUATION", "MALFORMED_RESPONSE",
	"MALFORMED_FUNCTION_CALL", "UNEXPECTED_TOOL_CALL", "TOO_MANY_TOOL_CALLS", "MISSING_THOUGHT_SIGNATURE",
	"PUP_LIMITED_DISABLED",
}

func (d *drawing) why(err error) (reason string, namesBlock bool) {
	switch {
	case d.errored != nil && d.errored.Status != "":
		return "stream_error_" + upstream.PlainCode(strings.ToLower(d.errored.Status)), false
	case d.errored != nil:
		return "stream_error_" + strconv.Itoa(d.errored.Code), false
	case d.block != "":
		return "blocked_" + upstream.PlainCode(strings.ToLower(d.block)), true
	case d.finish != "":
		return "finish_" + upstream.PlainCode(strings.ToLower(d.finish)), !slices.Contains(finishesNamingNoBlock, d.finish)
	case errors.Is(err, sse.ErrTruncated):
		return "stream_truncated", false
	case errors.Is(err, upstream.ErrMalformed):
		return "chunk_unreadable", false
	case errors.Is(err, media.ErrNoImages):
		return "stream_ended_no_finish", false
	}
	return "other", false
}

func (r rates) cost(u *usageWire) money.Reported {
	if u == nil {
		return money.Reported{}
	}
	image := u.CandidatesTokenCount
	if u.CandidatesTokensDetails != nil {
		image = 0
		for _, d := range u.CandidatesTokensDetails {
			if d.Modality == modalityImage {
				image += d.TokenCount
			}
		}
	}
	text := u.CandidatesTokenCount - image + u.ThoughtsTokenCount
	perMillion := money.Micros(u.PromptTokenCount)*r.prompt + money.Micros(text)*r.text + money.Micros(image)*r.image
	return money.ReportedCost(money.PerMTok(perMillion))
}
