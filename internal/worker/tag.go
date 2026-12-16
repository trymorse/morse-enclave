package worker

import (
	"fmt"
	"net/http"
	"slices"

	"morse/backend/internal/apierr"
	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
)

const (
	tagPath            = "/v1/chat/tag"
	tagMaxPictureBytes = 256 << 10
	// why: a 256 KiB picture base64-encoded inside a sealed data URL is ceil(256 KiB / 3) * 4 bytes, plus prompt text, JSON wrapper, and AEAD overhead.
	tagMaxSealedBytes  = ((tagMaxPictureBytes+2)/3)*4 + 8<<10
	TagMaxOutputTokens = 300
)

type tagRoute struct {
	model    catalog.ModelID
	endpoint catalog.EndpointID
}

var tagRoutes = []tagRoute{
	{model: "qwen/qwen4-35b-a3b", endpoint: "phala"},
	{model: "qwen/qwen4-35b-a3b-uncensored", endpoint: "phala"},
	{model: "z-ai/glm-5.3-flash", endpoint: "near"},
}

func isTagRoute(model catalog.ModelID, endpoint catalog.EndpointID, tier catalog.Tier) bool {
	if !tier.Sealed() {
		return false
	}
	return slices.Contains(tagRoutes, tagRoute{model: model, endpoint: endpoint})
}

var (
	errTagRouteNotAllowed = apierr.Invalid(http.StatusBadRequest, "tag_route_not_allowed", "AI tagging accepts only the sealed E2EE tagger routes: qwen/qwen4-35b-a3b or qwen/qwen4-35b-a3b-uncensored on Phala, or z-ai/glm-5.3-flash on NEAR.")
	errTagOutputLimit     = apierr.Invalid(http.StatusBadRequest, "tag_output_limit_exceeded", fmt.Sprintf("AI tagging requests may ask for at most %d output tokens.", TagMaxOutputTokens))
	errTagPayloadTooLarge = apierr.Invalid(http.StatusBadRequest, "tag_payload_too_large", fmt.Sprintf("AI tagging requests may carry at most one picture of up to %d bytes.", tagMaxPictureBytes))
	errTagNotAllowed      = apierr.Invalid(http.StatusBadRequest, "tag_request_not_allowed", "AI tagging requests may carry only an optional system message and one user message, with no tools or character prompts.")
)

func admitTag(o *openedChat) error {
	if o.asked <= 0 || o.asked > TagMaxOutputTokens {
		return errTagOutputLimit
	}
	if _, has := o.call.Field("tools"); has {
		return errTagNotAllowed
	}
	if _, has := o.call.Field("tool_choice"); has {
		return errTagNotAllowed
	}
	msgs, err := o.call.Messages()
	if err != nil {
		return err
	}
	if !validTagMessages(msgs) {
		return errTagNotAllowed
	}
	if o.promptBytes > tagMaxSealedBytes {
		return errTagPayloadTooLarge
	}
	return nil
}

func validTagMessages(msgs []chat.Message) bool {
	switch len(msgs) {
	case 1:
		return msgs[0].Role == "user"
	case 2:
		return msgs[0].Role == "system" && msgs[1].Role == "user"
	default:
		return false
	}
}
