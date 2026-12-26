package worker

import (
	"errors"
	"net/http"
	"slices"

	"golang.org/x/text/unicode/norm"

	"morse/backend/internal/apierr"
	"morse/backend/internal/chat"
	"morse/backend/internal/openaicompat"
)

func sendsImage(req *chat.Request) bool { return req.HasImage() }

func hasUltraPod(routes []chatRoute) bool {
	return slices.ContainsFunc(routes, func(r chatRoute) bool { return r.UltraPod })
}

func sendsVideo(req *chat.Request) bool { return req.HasVideo() }

func promptCounted(c chat.Call) bool { return c.AllTextPartsCounted() }

func textMessages(c chat.Call, fitsSmallerHost bool) int {
	if !fitsSmallerHost {
		return 0
	}
	n, ok := c.PlainTextMessageCount()
	if !ok || c.HasNonASCII() && !norm.NFC.IsNormal(c.Verbatim()) {
		return 0
	}
	return n
}

// withoutUnsealable drops the on-behalf endpoints from a request they cannot carry through their seal, and refuses it only
// when no endpoint is left.
func withoutUnsealable(req *chat.Request) narrowing {
	return strictNarrowing{name: "sealing", keep: func(routes []chatRoute) ([]chatRoute, error) {
		if !slices.ContainsFunc(routes, func(r chatRoute) bool { return r.onBehalf }) {
			return routes, nil
		}
		plain := openaicompat.Unsealable(req, false)
		if plain == nil {
			return routes, nil
		}
		var tools error
		toolsChecked := false
		hasNativeTools := false
		kept := make([]chatRoute, 0, len(routes))
		for _, r := range routes {
			if !r.onBehalf {
				kept = append(kept, r)
				continue
			}
			if r.NativeTools {
				hasNativeTools = true
				if !toolsChecked {
					tools = openaicompat.Unsealable(req, true)
					toolsChecked = true
				}
				if tools == nil {
					kept = append(kept, r)
				}
			}
		}
		if len(kept) == 0 {
			if hasNativeTools && tools != nil {
				return nil, unsealableRefusal(tools, true)
			}
			return nil, unsealableRefusal(plain, false)
		}
		return kept, nil
	}}
}

func unsealableRefusal(err error, tools bool) error {
	unsealable, ok := errors.AsType[*openaicompat.UnsealableField](err)
	if !ok {
		return err
	}
	advice := "Send only system, user, and assistant messages with string content."
	if tools {
		advice = "Send messages with string content, tools with only a name, a description, and parameters, tool_choice auto, none, or required, and tool call ids of letters, digits, _ and -."
	}
	return apierr.Invalid(http.StatusBadRequest, "unsealable_request", "Field "+unsealable.Name+" is refused in a plaintext request to this model, whose vendor's encryption would carry it in the clear. "+advice)
}
