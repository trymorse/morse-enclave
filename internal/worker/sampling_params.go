package worker

import (
	"encoding/json"
	"slices"
	"strconv"

	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
	"morse/backend/internal/consoles"
	"morse/backend/internal/openaicompat"
)

const HeaderDroppedParameters = "X-Dropped-Parameters"

func routeForwardsSettings(r chatRoute) bool {
	plain, ok := r.Upstream.(Plain)
	_, forwards := plain.Provider.(openaicompat.SettingsForwarder)
	return ok && forwards
}

func sentTemperature(req *chat.Request) (float64, bool) {
	raw, ok := req.Field("temperature")
	if !ok {
		return 0, false
	}
	var v float64
	if json.Unmarshal(raw, &v) != nil {
		return 0, false
	}
	return v, true
}

func allFixedAt(routes []chatRoute, temp float64) bool {
	if len(routes) == 0 {
		return false
	}
	for _, r := range routes {
		if r.FixedTemperature == nil || *r.FixedTemperature != temp {
			return false
		}
	}
	return true
}

func routeSupportsSetting(r chatRoute, name string, req *chat.Request) bool {
	if name == "n" {
		return true
	}
	if !routeForwardsSettings(r) {
		return false
	}
	switch name {
	case "response_format":
		format, asked := openaicompat.ResponseFormatOf(req)
		return !asked || r.ResponseFormats.Honours(format)
	case "temperature":
		if r.FixedTemperature == nil {
			return true
		}
		v, ok := sentTemperature(req)
		return ok && v == *r.FixedTemperature
	case "top_p":
		return !r.NoTopP
	case "stop":
		return !r.NoStop
	default:
		if s, ok := catalog.ParseSamplingSetting(name); ok {
			return r.Sampling.Takes(s)
		}
		return true
	}
}

type narrowedSettings struct {
	settings           []string
	dropped            []string
	podSamplingDiffers bool
	podExcludedBy      PodExclusion
}

func podSamplingDiffers(routes []chatRoute, set []string) bool {
	var podSampling catalog.Sampling
	for _, r := range routes {
		if r.UltraPod && routeForwardsSettings(r) {
			podSampling |= r.Sampling
		}
	}
	if podSampling == 0 {
		return false
	}
	for _, name := range set {
		if s, ok := catalog.ParseSamplingSetting(name); ok && podSampling.Takes(s) {
			return true
		}
	}
	return false
}

func narrowSamplingAndSettings(routes []chatRoute, c candidateOpenCtx, req *chat.Request, out *narrowedSettings) ([]chatRoute, error) {
	origRoutes := routes
	if !c.o.UltraPodSettings {
		routes = withoutPodSampling(routes)
	}
	if temp, ok := sentTemperature(req); ok && allFixedAt(routes, temp) {
		req = req.Without("temperature")
	}
	set, err := openaicompat.SettingsOf(req, c.o.KeySettings, consoles.Of(c.o.CallerHost))
	if err != nil {
		return nil, err
	}
	if len(set) == 0 {
		return routes, nil
	}
	out.podSamplingDiffers = podSamplingDiffers(origRoutes, set)
	narrow := narrowStrictSettings
	if c.want.dropUnsupportedParams {
		narrow = func(routes []chatRoute, req *chat.Request, set []string, settings *[]string) ([]chatRoute, error) {
			return narrowDroppingUnsupported(routes, req, set, settings, &out.dropped)
		}
	}
	hadPod := hasUltraPod(routes)
	narrowed, err := narrow(routes, req, set, &out.settings)
	if err != nil || len(narrowed) == 0 {
		return narrowed, err
	}
	if hadPod && !hasUltraPod(narrowed) {
		out.podExcludedBy = PodExcludedBySampling
	}
	return withLastResorts(narrowed, routes, req, out.settings), nil
}

func withoutPodSampling(routes []chatRoute) []chatRoute {
	kept := slices.Clone(routes)
	for i := range kept {
		if kept[i].UltraPod {
			kept[i].Sampling = 0
		}
	}
	return kept
}

func (o *openedChat) withPodDefaults(r chatRoute, g ChatGrant, c chat.Call) chat.Call {
	if !g.PodDefaults || !r.UltraPod || o.protocol.scheme != nil || r.DefaultTemperature == nil || slices.Contains(c.Settings, "temperature") {
		return c
	}
	c.Request = c.With("temperature", json.RawMessage(strconv.FormatFloat(*r.DefaultTemperature, 'g', -1, 64)))
	c.Settings = append(slices.Clone(c.Settings), "temperature")
	return c
}

func narrowStrictSettings(routes []chatRoute, req *chat.Request, set []string, settings *[]string) ([]chatRoute, error) {
	base := routes
	cur := routes
	var applied []string
	ordered := orderSettings(set)
	for _, name := range ordered {
		next := slices.DeleteFunc(slices.Clone(cur), func(r chatRoute) bool { return !routeSupportsSetting(r, name, req) })
		if len(next) > 0 {
			cur = next
			applied = append(applied, name)
			continue
		}
		if len(applied) > 0 && slices.ContainsFunc(base, func(r chatRoute) bool { return routeSupportsSetting(r, name, req) }) {
			return nil, openaicompat.IncompatibleParametersRefusal(append(applied, name))
		}
		return nil, strictSettingRefusal(name, req, base)
	}
	*settings = stripNoOpTemperature(set, req, cur)
	return cur, nil
}

func narrowDroppingUnsupported(routes []chatRoute, req *chat.Request, set []string, settings *[]string, dropped *[]string) ([]chatRoute, error) {
	cur := routes
	var kept []string
	for _, name := range orderSettings(set) {
		if !openaicompat.IsDroppableSampling(name) {
			next := slices.DeleteFunc(slices.Clone(cur), func(r chatRoute) bool { return !routeSupportsSetting(r, name, req) })
			if len(next) == 0 {
				return nil, strictSettingRefusal(name, req, cur)
			}
			cur = next
			kept = append(kept, name)
			continue
		}
		next := slices.DeleteFunc(slices.Clone(cur), func(r chatRoute) bool { return !routeSupportsSetting(r, name, req) })
		if len(next) > 0 {
			cur = next
			kept = append(kept, name)
			continue
		}
		*dropped = append(*dropped, name)
	}
	*settings = stripNoOpTemperature(kept, req, cur)
	return cur, nil
}

// why: alarm #3194. A route taking no penalty follows every route that takes it, sent without it: a penalty only
// discourages repeats, and while the one host taking them for 1017 Uncensored was busy every such key chat was refused.
var lastResortSettings = []string{"frequency_penalty", "presence_penalty"}

// why: on Dec 20, 2026 the Ultra GPU host alone took these for 1214 Uncensored, and while it failed every key chat
// setting one got a 502, though Lyber and OpenUncensored were up. They follow only behind GPU hosts: a vendor that
// takes the setting serves it as asked, so past one the chat stays strict.
var podLastResortSettings = []string{"top_k", "min_p", "repetition_penalty", "logit_bias"}

func withLastResorts(narrowed, routes []chatRoute, req *chat.Request, applied []string) []chatRoute {
	droppable := lastResortSettings
	if !slices.ContainsFunc(narrowed, func(r chatRoute) bool { return !r.UltraPod }) {
		droppable = slices.Concat(lastResortSettings, podLastResortSettings)
	}
	out := narrowed
	for _, r := range routes {
		if slices.ContainsFunc(narrowed, func(n chatRoute) bool { return n.endpoint == r.endpoint }) {
			continue
		}
		missing := slices.DeleteFunc(slices.Clone(applied), func(name string) bool { return routeSupportsSetting(r, name, req) })
		if len(missing) == 0 || slices.ContainsFunc(missing, func(name string) bool { return !slices.Contains(droppable, name) }) {
			continue
		}
		r.sentWithout = missing
		out = append(slices.Clip(out), r)
	}
	return out
}

func (r chatRoute) lastResort() bool { return len(r.sentWithout) > 0 }

func lastResorts(routes []chatRoute) []catalog.EndpointID {
	var ids []catalog.EndpointID
	for _, r := range routes {
		if r.lastResort() {
			ids = append(ids, r.endpoint)
		}
	}
	return ids
}

func orderSettings(set []string) []string {
	ordered := make([]string, 0, len(set))
	if slices.Contains(set, "response_format") {
		ordered = append(ordered, "response_format")
	}
	for _, name := range set {
		if name != "response_format" {
			ordered = append(ordered, name)
		}
	}
	return ordered
}

func stripNoOpTemperature(set []string, req *chat.Request, routes []chatRoute) []string {
	temp, ok := sentTemperature(req)
	if !ok || !allFixedAt(routes, temp) {
		return set
	}
	return slices.DeleteFunc(slices.Clone(set), func(name string) bool { return name == "temperature" })
}

func strictSettingRefusal(name string, req *chat.Request, base []chatRoute) error {
	if name == "response_format" {
		if format, asked := openaicompat.ResponseFormatOf(req); asked {
			return openaicompat.ResponseFormatRefusal(format)
		}
	}
	if name == "temperature" && len(base) > 0 && base[0].FixedTemperature != nil {
		return openaicompat.FixedTemperatureRefusal(req.Model, *base[0].FixedTemperature)
	}
	return openaicompat.SettingsRefusal(name)
}
