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

type settingsAsk struct {
	req      *chat.Request
	sampling []catalog.SamplingSetting
	applied  []string
	base     []chatRoute
}

func settingsNarrowings(c candidateOpenCtx, req *chat.Request, out *narrowedSettings) []narrowing {
	var ask settingsAsk
	return []narrowing{
		strictNarrowing{name: "settings", excludes: PodExcludedBySampling, keep: func(routes []chatRoute) ([]chatRoute, error) {
			return narrowSettings(routes, c, req, out, &ask)
		}},
		relaxableNarrowing{name: "sampling settings", excludes: PodExcludedBySampling, options: func(meeting []chatRoute) ([]relaxableOption, error) {
			return samplingOptions(meeting, c.want.dropUnsupportedParams, &ask, out)
		}},
	}
}

func isSamplingSetting(name string) bool {
	_, ok := catalog.ParseSamplingSetting(name)
	return ok
}

func samplingSettingsOf(set []string) []catalog.SamplingSetting {
	var sampling []catalog.SamplingSetting
	for _, name := range set {
		if s, ok := catalog.ParseSamplingSetting(name); ok {
			sampling = append(sampling, s)
		}
	}
	return sampling
}

func narrowSettings(routes []chatRoute, c candidateOpenCtx, req *chat.Request, out *narrowedSettings, ask *settingsAsk) ([]chatRoute, error) {
	origMeeting := meetingOf(routes)
	if !c.o.UltraPodSettings {
		routes = withoutPodSampling(routes)
	}
	base := meetingOf(routes)
	if temp, ok := sentTemperature(req); ok && allFixedAt(base, temp) {
		req = req.Without("temperature")
	}
	set, err := openaicompat.SettingsOf(req, c.o.KeySettings, consoles.Of(c.o.CallerHost))
	if err != nil {
		return nil, err
	}
	strict := slices.DeleteFunc(slices.Clone(set), isSamplingSetting)
	var settings, dropped []string
	if c.want.dropUnsupportedParams {
		_, err = narrowDroppingUnsupported(base, req, strict, &settings, &dropped)
	} else {
		_, err = narrowStrictSettings(base, req, strict, &settings)
	}
	if err != nil {
		return nil, err
	}
	applied := slices.DeleteFunc(strict, func(name string) bool { return slices.Contains(dropped, name) })
	out.podSamplingDiffers = podSamplingDiffers(origMeeting, set)
	out.settings, out.dropped = settings, dropped
	*ask = settingsAsk{req: req, sampling: samplingSettingsOf(set), applied: applied, base: base}
	return slices.DeleteFunc(slices.Clone(routes), func(r chatRoute) bool {
		return slices.ContainsFunc(applied, func(name string) bool { return !routeSupportsSetting(r, name, req) })
	}), nil
}

func samplingOptions(meeting []chatRoute, drop bool, ask *settingsAsk, out *narrowedSettings) ([]relaxableOption, error) {
	cur := meeting
	applied := slices.Clone(ask.applied)
	var options []relaxableOption
	for _, setting := range ask.sampling {
		name := setting.String()
		takes := func(r chatRoute) bool { return routeSupportsSetting(r, name, ask.req) }
		next := slices.DeleteFunc(slices.Clone(cur), func(r chatRoute) bool { return !takes(r) })
		switch {
		case len(next) > 0:
			cur = next
			applied = append(applied, name)
			options = append(options, relaxableOption{field: name, meets: takes, relaxes: samplingRelaxes(setting)})
			out.settings = append(slices.Clip(out.settings), name)
		case drop:
			out.dropped = append(slices.Clip(out.dropped), name)
		case len(applied) > 0 && slices.ContainsFunc(ask.base, takes):
			return nil, openaicompat.IncompatibleParametersRefusal(append(applied, name))
		default:
			return nil, strictSettingRefusal(name, ask.req, ask.base)
		}
	}
	return options, nil
}

func samplingRelaxes(s catalog.SamplingSetting) relaxRule {
	switch s {
	// why: alarm #3194. A penalty only discourages repeats, and while the one host taking them for 1017 Uncensored
	// was busy every key chat setting one was refused.
	case catalog.FrequencyPenalty, catalog.PresencePenalty:
		return relaxAlways
	// why: on Dec 20, 2026 the Ultra GPU host alone took these for 1214 Uncensored, and while it failed every key
	// chat setting one got a 502, though Lyber and OpenUncensored were up.
	case catalog.TopK, catalog.MinP, catalog.RepetitionPenalty, catalog.LogitBias:
		return relaxBehindUltraGPUHosts
	}
	panic("worker: unknown sampling setting " + s.String())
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
