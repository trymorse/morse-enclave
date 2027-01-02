package runware

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"morse/backend/internal/apierr"
	"morse/backend/internal/media"
	"morse/backend/internal/strictjson"
	"morse/backend/internal/upstream"
	"morse/backend/internal/uuid"
)

type imageModel struct {
	media.ImageSpec
	dims media.ImageDims
	checkpoint
	maxPrompt int
}

type checkpoint struct {
	steps     int
	cfg       float64
	scheduler string
	tags      string
}

func (c checkpoint) prompt(prompt string) string {
	first, _, _ := strings.Cut(c.tags, ",")
	if c.tags == "" || strings.Contains(strings.ToLower(prompt), first) {
		return prompt
	}
	return c.tags + ", " + prompt
}

var sdxlSizes = media.SizeTable(map[string][2]int{
	"1:1 1k": {1024, 1024}, "16:9 1k": {1344, 768}, "9:16 1k": {768, 1344}, "4:3 1k": {1216, 896},
	"3:4 1k": {896, 1216}, "3:2 1k": {1216, 832}, "2:3 1k": {832, 1216},
	"21:9 1k": {1536, 640}, "4:5 1k": {896, 1152}, "5:4 1k": {1152, 896},
})

func unchecked(s media.ImageSpec) media.ImageSpec {
	s.Seed, s.NegativePrompt = false, 0
	return s
}

var sdxl = media.ImageDims{Base: sdxlSizes}

// Runware takes Seedream 5.0 Lite only at its listed sizes, and Seedream 4.5 at its recommended 2K ones, so both
// draw those at 1k and 2k alike, at one price.
var seedream5LiteSizes = twoKOnly(map[string][2]int{
	"1:1": {2048, 2048}, "16:9": {2848, 1600}, "9:16": {1600, 2848}, "4:3": {2304, 1728},
	"3:4": {1728, 2304}, "3:2": {2496, 1664}, "2:3": {1664, 2496},
})

var seedream45Sizes = twoKOnly(map[string][2]int{
	"1:1": {2048, 2048}, "16:9": {2560, 1440}, "9:16": {1440, 2560}, "4:3": {2304, 1728},
	"3:4": {1728, 2304}, "3:2": {2496, 1664}, "2:3": {1664, 2496},
})

func twoKOnly(byRatio map[string][2]int) map[media.Size]media.Dims {
	sizes := map[string][2]int{}
	for ratio, d := range byRatio {
		sizes[ratio+" 1k"], sizes[ratio+" 2k"] = d, d
	}
	return media.SizeTable(sizes)
}

// why: Runware's schemas (2026-11-22) take Muse Image, Kling Image 4.0, and FLUX 3 Image only at their listed sizes, and
// Seedream 5.5, FLUX 3 Klein, GPT Image 2.6, and Ideogram 4.6 at any size within bounds the standard sizes keep.
var museSizes = media.SizeTable(map[string][2]int{
	"1:1 2k": {1600, 1600}, "3:2 2k": {1920, 1280}, "2:3 2k": {1280, 1920}, "4:3 2k": {1792, 1344},
	"3:4 2k": {1344, 1792}, "16:9 2k": {2048, 1152}, "9:16 2k": {1152, 2048}, "21:9 2k": {2352, 1008},
})

var klingImage4Sizes = media.SizeTable(map[string][2]int{
	"1:1 2k": {2048, 2048}, "3:2 2k": {2496, 1664}, "2:3 2k": {1664, 2496}, "4:3 2k": {2336, 1760},
	"3:4 2k": {1760, 2336}, "16:9 2k": {2720, 1536}, "9:16 2k": {1536, 2720}, "21:9 2k": {3136, 1326},
	"1:1 4k": {4096, 4096}, "3:2 4k": {4992, 3328}, "2:3 4k": {3328, 4992}, "4:3 4k": {4672, 3520},
	"3:4 4k": {3520, 4672}, "16:9 4k": {5440, 3072}, "9:16 4k": {3072, 5440}, "21:9 4k": {6272, 2651},
})

var flux3Sizes = media.SizeTable(map[string][2]int{
	"1:1 1k": {1024, 1024}, "16:9 1k": {1360, 768}, "9:16 1k": {768, 1360}, "4:3 1k": {1184, 880},
	"3:4 1k": {880, 1184}, "3:2 1k": {1248, 832}, "2:3 1k": {832, 1248},
	"21:9 1k": {1568, 672}, "4:5 1k": {912, 1152}, "5:4 1k": {1152, 912},
	"1:1 2k": {2048, 2048}, "16:9 2k": {2736, 1536}, "9:16 2k": {1536, 2736}, "4:3 2k": {2368, 1776},
	"3:4 2k": {1776, 2368}, "3:2 2k": {2512, 1664}, "2:3 2k": {1664, 2512},
	"21:9 2k": {3136, 1344}, "4:5 2k": {1824, 2288}, "5:4 2k": {2288, 1824},
})

var imageModels = map[string]imageModel{
	"bfl:7@1":                       {ImageSpec: media.Flux2Max, dims: media.ImageDims{Base: media.StandardSizes}},
	"bfl:5@1":                       {ImageSpec: media.Flux2Pro, dims: media.ImageDims{Base: media.StandardSizes}},
	"bytedance:seedream@5.0-pro":    {ImageSpec: unchecked(media.Seedream5Pro), dims: media.ImageDims{Base: media.StandardSizes}},
	"bytedance:seedream@5.0-lite":   {ImageSpec: media.Seedream5Lite, dims: media.ImageDims{Base: seedream5LiteSizes}, maxPrompt: 3_000},
	"bytedance:seedream@4.5":        {ImageSpec: media.Seedream45, dims: media.ImageDims{Base: seedream45Sizes}, maxPrompt: 3_000},
	"alibaba:qwen-image@3.0-pro":    {ImageSpec: unchecked(media.QwenImage3), dims: media.ImageDims{Base: media.StandardSizes}},
	"ideogram:4.5@0":                {ImageSpec: unchecked(media.Ideogram45), dims: media.ImageDims{Base: media.StandardSizes, Text: media.IdeogramSizes}},
	"meta:muse@image":               {ImageSpec: media.MuseImage, dims: media.ImageDims{Base: museSizes}},
	"bytedance:seedream@5.5":        {ImageSpec: media.Seedream55, dims: media.ImageDims{Base: media.StandardSizes}, maxPrompt: 10_000},
	"klingai:kling-image@4.0":       {ImageSpec: media.KlingImage4, dims: media.ImageDims{Base: klingImage4Sizes}},
	"bfl:flux@3-image":              {ImageSpec: media.Flux3, dims: media.ImageDims{Base: flux3Sizes}},
	"bfl:flux@3-image-klein":        {ImageSpec: media.Flux3Klein, dims: media.ImageDims{Base: media.StandardSizes}, maxPrompt: 10_000},
	"openai:gpt-image@2.6-sunburst": {ImageSpec: media.GPTImage26, dims: media.ImageDims{Base: media.StandardSizes}},
	"ideogram:4.6@0":                {ImageSpec: media.Ideogram46, dims: media.ImageDims{Base: media.StandardSizes}, maxPrompt: 10_000},
	"civitai:312530@1457203":        {ImageSpec: media.SDXLCheckpoint, dims: sdxl, checkpoint: checkpoint{steps: 30, cfg: 4, scheduler: "DPM++ 2M SDE Karras"}, maxPrompt: 3_000},
	"civitai:139562@789646":         {ImageSpec: media.SDXLCheckpoint, dims: sdxl, checkpoint: checkpoint{steps: 30, scheduler: "DPM++ SDE Karras"}, maxPrompt: 3_000},
	"civitai:1125067@1471829": {ImageSpec: media.SDXLCheckpoint, dims: sdxl, checkpoint: checkpoint{
		steps: 30, cfg: 4.5, scheduler: "DPM++ 2M Karras", tags: "masterpiece, best quality, high quality, ultra-detailed, realistic",
	}, maxPrompt: 2_932},
	"civitai:140272@1617798": {ImageSpec: media.SDXLCheckpoint, dims: sdxl, checkpoint: checkpoint{
		steps: 28, cfg: 6, scheduler: "Euler a", tags: "masterpiece, best quality",
	}, maxPrompt: 2_973},
}

type Images struct {
	vendor upstream.Endpoint
	imageModel
	model string
	Poll  time.Duration
}

func NewImages(baseURL, apiKey, model string, httpClient *http.Client) (*Images, error) {
	info, err := media.Lookup(imageModels, media.ImageModel, model, "runware")
	if err != nil {
		return nil, err
	}
	return &Images{vendor: upstream.Endpoint{BaseURL: baseURL, Auth: upstream.Bearer(apiKey), HTTP: httpClient}, imageModel: info, model: model}, nil
}

func (p *Images) Spec() media.ImageSpec {
	spec := p.ImageSpec
	spec.MaxPromptRunes = p.maxPrompt
	return spec
}

func (p *Images) CheckImages(req *media.ImageRequest) error {
	if err := p.ImageSpec.CheckImages(req); err != nil {
		return err
	}
	if p.maxPrompt > 0 && utf8.RuneCountInString(req.Prompt()) > p.maxPrompt {
		return strictjson.Invalid(fmt.Sprintf("prompt must be at most %d characters for this model.", p.maxPrompt))
	}
	return nil
}

type imageInputs struct {
	ReferenceImages []string `json:"referenceImages"`
}

type imageSettings struct {
	Quality string `json:"quality"`
}

type imageTask struct {
	TaskType       string         `json:"taskType"`
	TaskUUID       string         `json:"taskUUID"`
	Model          string         `json:"model"`
	PositivePrompt string         `json:"positivePrompt"`
	NegativePrompt string         `json:"negativePrompt,omitempty"`
	Seed           *int64         `json:"seed,omitempty"`
	Width          int            `json:"width"`
	Height         int            `json:"height"`
	Steps          int            `json:"steps,omitempty"`
	CFGScale       float64        `json:"CFGScale,omitempty"`
	Scheduler      string         `json:"scheduler,omitempty"`
	NumberResults  int            `json:"numberResults"`
	OutputType     string         `json:"outputType"`
	OutputFormat   string         `json:"outputFormat"`
	IncludeCost    bool           `json:"includeCost"`
	DeliveryMethod string         `json:"deliveryMethod"`
	Inputs         *imageInputs   `json:"inputs,omitempty"`
	Settings       *imageSettings `json:"settings,omitempty"`
	Safety         *safety        `json:"safety,omitempty"`
}

func (p *Images) GenerateImages(ctx context.Context, req *media.ImageRequest) (media.Images, error) {
	dims := p.dims.For(req)
	task := imageTask{
		TaskType: "imageInference", TaskUUID: uuid.Format(uuid.New()), Model: p.model, PositivePrompt: p.prompt(req.Prompt()),
		NegativePrompt: req.NegativePrompt(), Seed: req.Seed, Width: dims.Width, Height: dims.Height, Steps: p.steps, CFGScale: p.cfg, Scheduler: p.scheduler, NumberResults: req.N,
		// Runware prices by compute, not by request: the same request cost $0.0013 and then $0.0019
		// (2026-10-03).
		OutputType: "base64Data", OutputFormat: "JPG", IncludeCost: true, DeliveryMethod: "async", Safety: safetyOf(req.Filtered),
	}
	if refs := req.References(); len(refs) > 0 {
		task.Inputs = &imageInputs{ReferenceImages: refs}
	}
	if req.Quality != "" {
		task.Settings = &imageSettings{Quality: req.Quality}
	}
	// why: Runware names a call by this, and it says no more of a refused one than of any other.
	upstream.NoteRequestID(ctx, task.TaskUUID)
	if _, err := send(ctx, p.vendor, task, media.MaxImagesBody); err != nil {
		return media.Images{}, err
	}
	var out media.Images
	seen := map[string]bool{}
	err := media.PollUntil(ctx, p.Poll, func(ctx context.Context) (bool, error) {
		r, err := send(ctx, p.vendor, pollTask(task.TaskUUID), media.MaxImagesBody)
		final := upstream.Final(err, upstream.UnusableEnds)
		if err != nil && !final {
			return false, nil
		}
		for _, item := range r.Data {
			key := cmp.Or(item.ImageUUID, item.ImageBase64Data)
			if item.Status != "success" || seen[key] {
				continue
			}
			seen[key] = true
			if req.Filtered && item.flagged() {
				return true, apierr.ErrContentFilter
			}
			img, err := media.NewImage(item.ImageBase64Data)
			if err != nil {
				return true, err
			}
			out.List = append(out.List, img)
			out.Cost = out.Cost.Add(cost(item).Delivered())
		}
		return final || len(out.List) >= req.N, err
	})
	if errors.Is(err, apierr.ErrContentFilter) && req.Filtered {
		return media.Images{}, err
	}
	return out.Partial(req.N, err)
}
