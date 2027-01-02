package runware

import (
	"context"
	"net/http"
	"time"

	"morse/backend/internal/health"
	"morse/backend/internal/jobs"
	"morse/backend/internal/media"
	"morse/backend/internal/upstream"
	"morse/backend/internal/uuid"
)

const (
	videoTTL   = int(media.VendorKeep / time.Second)
	outputHost = ".runware.ai"
)

type videoModel struct {
	media.VideoSpec
	sizes           map[media.Size]media.Dims
	frameResolution bool
	klingSound      bool
}

func takingReferences(spec media.VideoSpec, most int) media.VideoSpec {
	spec.MaxReferenceImages = most
	return spec
}

// why: each model's schema.json at runware.ai/docs/models (2026-12-30) gives these; Runware takes a value at the limit
// and counts a prompt in code points (probed 2026-12-30).
var (
	klingFrames       = media.PictureLimits{MinSide: 300, MaxRatioPercent: 250, MaxBytes: 10 << 20}
	seedancePictures  = media.PictureLimits{MinSide: 300, MaxSide: 6000, MaxRatioPercent: 250, MaxBytes: 30 << 20}
	miniMaxPictures   = media.PictureLimits{MinSide: 256, MaxSide: 5760, MaxRatioPercent: 250, MaxBytes: 30 << 20}
	wanPictures       = media.PictureLimits{MinSide: 240, MaxSide: 8000, MaxRatioPercent: 800, MaxBytes: 20 << 20}
	omniFlashPictures = media.PictureLimits{MaxSide: 4096, MaxBytes: 20_000_000}
	heyGenPictures    = media.PictureLimits{MaxBytes: 16 << 20}
	pVideoFrames      = media.PictureLimits{MaxBytes: 20 << 20}
	pVideoReferences  = media.PictureLimits{MaxSide: 4096, MaxBytes: 20 << 20}
)

func within(spec media.VideoSpec, promptRunes [2]int, frames, references media.PictureLimits) media.VideoSpec {
	spec.MinPromptRunes, spec.MaxPromptRunes = promptRunes[0], promptRunes[1]
	spec.FrameLimits, spec.ReferenceLimits = frames, references
	return spec
}

var videoModels = map[string]videoModel{
	"klingai:kling-video@3-pro": {
		VideoSpec:  within(media.KlingV3Pro, [2]int{2, 2500}, klingFrames, media.PictureLimits{}),
		sizes:      media.SizeTable(map[string][2]int{"16:9 1080p": {1920, 1080}, "9:16 1080p": {1080, 1920}, "1:1 1080p": {1440, 1440}}),
		klingSound: true,
	},
	"bytedance:seedance@2.5": {
		VideoSpec: within(takingReferences(media.Seedance25, 30), [2]int{2, 50_000}, seedancePictures, seedancePictures),
		sizes: media.SizeTable(map[string][2]int{
			"16:9 480p": {854, 480}, "9:16 480p": {480, 854}, "1:1 480p": {640, 640},
			"16:9 720p": {1280, 720}, "9:16 720p": {720, 1280}, "1:1 720p": {960, 960},
			"16:9 1080p": {1920, 1080}, "9:16 1080p": {1080, 1920}, "1:1 1080p": {1440, 1440},
		}),
		frameResolution: true,
	},
	"minimax:h3@max": {
		VideoSpec: within(takingReferences(media.MiniMaxH3Max, 9), [2]int{2, 7000}, miniMaxPictures, miniMaxPictures),
		sizes: media.SizeTable(map[string][2]int{
			"16:9 480p": {832, 480}, "9:16 480p": {480, 832}, "1:1 480p": {480, 480},
			"16:9 768p": {1344, 768}, "9:16 768p": {768, 1344}, "1:1 768p": {768, 768},
		}),
		frameResolution: true,
	},
	"alibaba:wan@3.0": {
		VideoSpec: within(takingReferences(media.Wan30, 10), [2]int{2, 20_000}, wanPictures, wanPictures),
		sizes: media.SizeTable(map[string][2]int{
			"16:9 480p": {832, 480}, "9:16 480p": {480, 832}, "1:1 480p": {624, 624},
			"16:9 720p": {1280, 720}, "9:16 720p": {720, 1280}, "1:1 720p": {960, 960},
			"16:9 1080p": {1920, 1080}, "9:16 1080p": {1080, 1920}, "1:1 1080p": {1440, 1440},
		}),
		frameResolution: true,
	},
	"google:gemini@omni-flash-1.2": {
		VideoSpec: within(media.GeminiOmniFlash12, [2]int{1, 40_000}, omniFlashPictures, omniFlashPictures),
		sizes: media.SizeTable(map[string][2]int{
			"16:9 720p": {1280, 720}, "9:16 720p": {720, 1280},
			"16:9 1080p": {1920, 1080}, "9:16 1080p": {1080, 1920},
		}),
		frameResolution: true,
	},
	"heygen:video@1.0": {
		VideoSpec: within(media.HeyGenVideo1, [2]int{1, 32_000}, heyGenPictures, heyGenPictures),
		sizes: media.SizeTable(map[string][2]int{
			"16:9 480p": {832, 480}, "9:16 480p": {480, 832}, "1:1 480p": {480, 480},
			"16:9 768p": {1344, 768}, "9:16 768p": {768, 1344}, "1:1 768p": {768, 768},
		}),
		frameResolution: true,
	},
	"prunaai:p-video@2-pro": {
		VideoSpec: within(media.PVideo2Pro, [2]int{1, 10_000}, pVideoFrames, pVideoReferences),
		sizes: media.SizeTable(map[string][2]int{
			"16:9 480p": {832, 480}, "9:16 480p": {480, 832}, "1:1 480p": {480, 480},
			"16:9 768p": {1344, 768}, "9:16 768p": {768, 1344}, "1:1 768p": {768, 768},
		}),
		frameResolution: true,
	},
	"minimax:h3@0": {
		VideoSpec: within(media.MiniMaxH3, [2]int{2, 7000}, miniMaxPictures, miniMaxPictures),
		sizes: media.SizeTable(map[string][2]int{
			"16:9 768p": {1344, 768}, "9:16 768p": {768, 1344}, "1:1 768p": {768, 768},
			"16:9 1440p": {2560, 1440}, "9:16 1440p": {1440, 2560}, "1:1 1440p": {1440, 1440},
		}),
		frameResolution: true,
	},
	"bytedance:seedance@2.5-flash": {
		VideoSpec: within(media.Seedance25Flash, [2]int{2, 50_000}, seedancePictures, seedancePictures),
		sizes: media.SizeTable(map[string][2]int{
			"16:9 480p": {854, 480}, "9:16 480p": {480, 854}, "1:1 480p": {640, 640},
			"16:9 720p": {1280, 720}, "9:16 720p": {720, 1280}, "1:1 720p": {960, 960},
		}),
		frameResolution: true,
	},
	"bytedance:seedance@2.0-mini": {
		VideoSpec: within(media.Seedance20Mini, [2]int{2, 10_000}, seedancePictures, seedancePictures),
		sizes: media.SizeTable(map[string][2]int{
			"16:9 480p": {864, 496}, "9:16 480p": {496, 864}, "1:1 480p": {640, 640},
			"16:9 720p": {1280, 720}, "9:16 720p": {720, 1280}, "1:1 720p": {960, 960},
		}),
		frameResolution: true,
	},
	"bytedance:seedance@2.0-fast": {
		VideoSpec: within(takingReferences(media.Seedance20Fast, 9), [2]int{2, 10_000}, seedancePictures, seedancePictures),
		sizes: media.SizeTable(map[string][2]int{
			"16:9 480p": {864, 496}, "9:16 480p": {496, 864}, "1:1 480p": {640, 640},
			"16:9 720p": {1280, 720}, "9:16 720p": {720, 1280}, "1:1 720p": {960, 960},
		}),
		frameResolution: true,
	},
}

type Videos struct {
	vendor upstream.Endpoint
	videoModel
	media.VendorHosted
	model string
}

func NewVideos(baseURL, apiKey, model string, httpClient *http.Client) (*Videos, error) {
	info, err := media.Lookup(videoModels, media.VideoModel, model, "runware")
	if err != nil {
		return nil, err
	}
	return &Videos{vendor: upstream.Endpoint{BaseURL: baseURL, Auth: upstream.Bearer(apiKey), HTTP: httpClient}, videoModel: info, VendorHosted: media.VendorHosted{Client: httpClient, HostSuffix: outputHost}, model: model}, nil
}

type frameImage struct {
	Image string `json:"image"`
	Frame string `json:"frame"`
}

type videoInputs struct {
	FrameImages     []frameImage `json:"frameImages,omitempty"`
	ReferenceImages []string     `json:"referenceImages,omitempty"`
}

type videoSettings struct {
	Audio *bool `json:"audio"`
}

type klingSettings struct {
	Sound *bool `json:"sound"`
}

type videoProviderSettings struct {
	Klingai klingSettings `json:"klingai"`
}

type videoTask struct {
	TaskType         string                 `json:"taskType"`
	TaskUUID         string                 `json:"taskUUID"`
	Model            string                 `json:"model"`
	PositivePrompt   string                 `json:"positivePrompt"`
	Duration         int                    `json:"duration"`
	Width            int                    `json:"width,omitempty"`
	Height           int                    `json:"height,omitempty"`
	Resolution       string                 `json:"resolution,omitempty"`
	NumberResults    int                    `json:"numberResults"`
	OutputType       string                 `json:"outputType"`
	OutputFormat     string                 `json:"outputFormat"`
	IncludeCost      bool                   `json:"includeCost"`
	DeliveryMethod   string                 `json:"deliveryMethod"`
	TTL              int                    `json:"ttl"`
	Inputs           *videoInputs           `json:"inputs,omitempty"`
	Settings         *videoSettings         `json:"settings,omitempty"`
	ProviderSettings *videoProviderSettings `json:"providerSettings,omitempty"`
	Safety           *safety                `json:"safety,omitempty"`
}

func (p *Videos) SubmitVideo(ctx context.Context, req *media.VideoRequest, s media.Submission) (media.Submitted, error) {
	task := videoTask{
		TaskType: "videoInference", TaskUUID: uuid.Format(uuid.New()), Model: p.model, PositivePrompt: req.Prompt(), Duration: req.Seconds,
		NumberResults: 1, OutputType: "URL", OutputFormat: "MP4", IncludeCost: true, DeliveryMethod: "async", TTL: videoTTL, Safety: safetyOf(s.Filtered),
	}
	if first := req.FirstFrame(); first != "" {
		task.Inputs = &videoInputs{FrameImages: []frameImage{{Image: first, Frame: "first"}}}
		if last := req.LastFrame(); last != "" {
			task.Inputs.FrameImages = append(task.Inputs.FrameImages, frameImage{Image: last, Frame: "last"})
		}
		if p.frameResolution {
			task.Resolution = req.Resolution
		}
	} else {
		// why: Runware refuses frames beside reference pictures, and a clip from reference pictures is sized by width and height, as a clip from words is.
		if refs := req.ReferenceImages(); len(refs) > 0 {
			task.Inputs = &videoInputs{ReferenceImages: refs}
		}
		dims := p.sizes[req.Size]
		task.Width, task.Height = dims.Width, dims.Height
	}
	switch {
	case req.Audio == nil:
	case p.klingSound:
		task.ProviderSettings = &videoProviderSettings{Klingai: klingSettings{Sound: req.Audio}}
	default:
		task.Settings = &videoSettings{Audio: req.Audio}
	}
	upstream.NoteRequestID(ctx, task.TaskUUID)
	if _, err := send(ctx, p.vendor, task, media.MaxReplyBody); err != nil {
		return media.Submitted{}, err
	}
	return media.Submitted{VendorID: task.TaskUUID}, nil
}

func (p *Videos) PollVideo(ctx context.Context, vendorID string) (jobs.Poll, error) {
	r, err := send(ctx, p.vendor, pollTask(vendorID), media.MaxReplyBody)
	if err != nil {
		return jobs.Poll{}, err
	}
	poll := jobs.Poll{Status: jobs.Running}
	for _, item := range r.Data {
		switch item.Status {
		case "success":
			// why: the poll reports no cost here, so a clip nobody will see is not charged for.
			if item.flagged() {
				poll.Status, poll.Failure = jobs.Failed, jobs.ContentFilter
				return poll, nil
			}
			poll.Cost = cost(item)
			if !p.Accepts(item.VideoURL) {
				poll.Status, poll.Failure, poll.Why, poll.Link = jobs.Failed, jobs.UpstreamError, media.LinkRefusal(item.VideoURL), health.LinkOf(item.VideoURL)
				return poll, nil
			}
			poll.Status, poll.OutputURL = jobs.Completed, item.VideoURL
			return poll, nil
		case "processing":
			poll.Progress = max(poll.Progress, min(item.Progress, 99))
		}
	}
	return poll, nil
}

// why: a finished task answers getResponse again with the verdict it finished with (probed 2026-12-23), so the clip's
// verdict is read from Runware when it is watched rather than kept with the job.
func (p *Videos) JudgedVideo(ctx context.Context, vendorID string) media.Verdict {
	r, err := send(ctx, p.vendor, pollTask(vendorID), media.MaxReplyBody)
	if err != nil {
		return media.Unjudged
	}
	verdict := media.Unjudged
	for _, item := range r.Data {
		switch {
		case item.flagged():
			return media.Flagged
		case item.Status == "success" && item.NSFW != nil:
			verdict = media.Cleared
		}
	}
	return verdict
}
