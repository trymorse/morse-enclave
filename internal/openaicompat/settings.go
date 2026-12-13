package openaicompat

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"morse/backend/internal/apierr"
	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
	"morse/backend/internal/consoles"
)

var Settings = slices.Concat([]string{"n", "response_format", "seed", "stop", "temperature", "top_p"}, catalog.SamplingSettings())

// SettingsField is the key setting that lets Settings reach the host.
const SettingsField = "forward_settings"

// unhonoured are the fields that change the reply and that no host is sent, so an API key's chat that sets one is
// refused. Each maps to whether a value leaves the reply as it would be without the field.
var unhonoured = map[string]func(json.RawMessage) bool{
	"audio":              isNull,
	"logprobs":           isFalse,
	"modalities":         isTextOnly,
	"prediction":         isNull,
	"top_logprobs":       isZero,
	"verbosity":          isNull,
	"web_search_options": isNull,
}

var changesNothing = map[string]func(json.RawMessage) bool{
	"response_format":    isTextFormat,
	"frequency_penalty":  isZero,
	"presence_penalty":   isZero,
	"logit_bias":         isEmptyObject,
	"repetition_penalty": isOne,
}

const MaxFallbackModels = 3

var (
	errModelsList = apierr.Invalid(http.StatusBadRequest, "unsupported_parameter",
		"models is refused: Morse serves a request on the one model it names and fails over between that model's hosts, not to another model. "+
			"Send model alone, and try another model yourself when a request fails.").Naming("models")
	ErrModelsSealed = apierr.Invalid(http.StatusBadRequest, "e2ee_field_refused",
		"Field models is refused with multiple models on e2ee requests, which seal prompts to a single model.").Naming("models")
	errInvalidModels = apierr.InvalidParameter(
		"models must be a non-empty array of 1 to 3 non-empty model ID strings.").Naming("models")
	errTooManyModels = apierr.InvalidParameter(
		"models accepts at most 3 unique model IDs.").Naming("models")
	errModelRequired = apierr.InvalidParameter("model is required.").Naming("model")
)

func isOneModel(raw json.RawMessage) bool {
	var models []json.RawMessage
	return isNull(raw) || json.Unmarshal(raw, &models) == nil && len(models) <= 1
}

func IsMultiModel(req *chat.Request) bool {
	raw, named := req.Field("models")
	if !named || isNull(raw) {
		return false
	}
	var items []string
	if json.Unmarshal(raw, &items) != nil {
		return !isOneModel(raw)
	}
	if len(items) > 1 {
		return true
	}
	return len(items) == 1 && req.Model != "" && items[0] != req.Model
}

func ModelsOf(req *chat.Request, fallbacksEnabled bool) ([]string, error) {
	raw, named := req.Field("models")
	if !named || isNull(raw) {
		if req.Model == "" {
			return nil, errModelRequired
		}
		return []string{req.Model}, nil
	}
	if !fallbacksEnabled {
		if !isOneModel(raw) {
			return nil, errModelsList
		}
		if req.Model == "" {
			return nil, errModelRequired
		}
		return []string{req.Model}, nil
	}
	return parseModelsList(req.Model, raw)
}

func parseModelsList(primary string, raw json.RawMessage) ([]string, error) {
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil || len(items) == 0 {
		return nil, errInvalidModels
	}
	if len(items) > MaxFallbackModels {
		return nil, errTooManyModels
	}
	list := make([]string, 0, len(items)+1)
	if primary != "" {
		list = append(list, primary)
	}
	for _, item := range items {
		var s string
		if json.Unmarshal(item, &s) != nil || strings.TrimSpace(s) == "" {
			return nil, errInvalidModels
		}
		if !slices.Contains(list, s) {
			list = append(list, s)
		}
	}
	if len(list) > MaxFallbackModels {
		return nil, errTooManyModels
	}
	return list, nil
}

// maxStops is the most stop strings the OpenAI API takes.
const maxStops = 4

// SettingsForwarder is a provider that sends a call's Settings to its host.
type SettingsForwarder interface{ ForwardsSettings() }

func (*Provider) ForwardsSettings() {}

// SettingsOf reads the Settings an API key's plaintext chat sets, which forward lets reach the host, and refuses the
// chat when it sets one that forward does not let through or a field that no host is sent and that changes the reply.
// Every other field, such as user, metadata, store, or service_tier, is dropped as it is for every chat.
func SettingsOf(req *chat.Request, forward bool, console string) ([]string, error) {
	for _, name := range req.FieldNames() {
		if noOp, ok := unhonoured[name]; ok {
			if raw, _ := req.Field(name); !noOp(raw) {
				return nil, unhonouredRefusal(name)
			}
		}
	}
	var set []string
	for _, name := range Settings {
		raw, ok := settingValue(req, name)
		if !ok {
			continue
		}
		if err := checkSetting(name, raw); err != nil {
			return nil, err
		}
		if !forward {
			return nil, settingOffRefusal(name, console)
		}
		set = append(set, name)
	}
	return set, nil
}

func settingValue(req *chat.Request, name string) (json.RawMessage, bool) {
	raw, ok := req.Field(name)
	noOp := changesNothing[name]
	return raw, ok && !isNull(raw) && (noOp == nil || !noOp(raw))
}

func SetsSetting(req *chat.Request) bool {
	return slices.ContainsFunc(Settings, func(name string) bool {
		_, set := settingValue(req, name)
		return set
	})
}

// SettingsRefusal answers a chat whose Settings no host of its model takes.
func SettingsRefusal(name string) error {
	return apierr.Invalid(http.StatusBadRequest, "unsupported_parameter",
		name+" is refused: no host that serves this model takes it through Morse. Send the request without "+name+", or set provider.drop_unsupported_parameters to true.").Naming(name)
}

func FixedTemperatureRefusal(model string, fixed float64) error {
	v := strconv.FormatFloat(fixed, 'f', -1, 64)
	return apierr.Invalid(http.StatusBadRequest, "unsupported_parameter",
		fmt.Sprintf("temperature is refused: %s fixes temperature at %s. Send temperature %s, omit temperature, or set provider.drop_unsupported_parameters to true.", model, v, v)).Naming("temperature")
}

func IncompatibleParametersRefusal(params []string) error {
	joined := strings.Join(params, ", ")
	last := params[len(params)-1]
	return apierr.Invalid(http.StatusBadRequest, "incompatible_parameters",
		fmt.Sprintf("The requested parameters (%s) cannot be combined on a single host for this model and tier. Check provider_parameters in GET /v1/models, drop one of the conflicting parameters, or set provider.drop_unsupported_parameters to true.", joined)).Naming(last)
}

func IsDroppableSampling(name string) bool {
	if name == "temperature" || name == "top_p" || name == "stop" || name == "seed" {
		return true
	}
	_, ok := catalog.ParseSamplingSetting(name)
	return ok
}

func ResponseFormatOf(req *chat.Request) (catalog.ResponseFormat, bool) {
	var format struct{ Type string }
	if req.Decode("response_format", &format) != nil {
		return 0, false
	}
	return catalog.ParseResponseFormat(format.Type)
}

func ResponseFormatRefusal(f catalog.ResponseFormat) error {
	return apierr.Invalid(http.StatusBadRequest, "unsupported_parameter",
		"response_format "+f.String()+" is refused: no host that serves this model through Morse honours it, so the reply would not follow it. "+
			"Send the request without response_format, with {\"type\":\"text\"}, or to a model whose hosts honour it.").Naming("response_format")
}

// why: a key cannot change its own settings, since PATCH /v1/keys/{id} takes a login, so the refusal sends the caller
// to the keys page of the console it signs in to.
func settingOffRefusal(name, console string) error {
	return apierr.Invalid(http.StatusBadRequest, "setting_not_forwarded",
		name+" is refused: this API key has \"Let my settings reach the model host\" ("+SettingsField+") turned off, so Morse would drop it. "+
			"Turn it back on for the key in the Morse developer console, at "+console+consoles.KeysPath+", or send the request without "+name+".").Naming(name)
}

func unhonouredRefusal(name string) error {
	return apierr.Invalid(http.StatusBadRequest, "unsupported_parameter",
		name+" is refused: Morse sends it to no host, so the reply would not follow it. Send the request without "+name+".").Naming(name)
}

// why: OpenAI takes at most 300 logit_bias entries; a host takes whatever its own body limit allows, so Morse holds the bound itself.
const maxLogitBias = 300

func checkSetting(name string, raw json.RawMessage) error {
	var ok bool
	switch name {
	case "n":
		var n json.Number
		ok = json.Unmarshal(raw, &n) == nil && n.String() == "1"
		if !ok {
			return apierr.InvalidParameter("n must be 1: Morse returns one choice per request.").Naming("n")
		}
	case "temperature":
		ok = numberWithin(raw, 0, 2)
	case "top_p":
		ok = numberWithin(raw, 0, 1)
	case "seed":
		var seed int64
		ok = json.Unmarshal(raw, &seed) == nil
	case "stop":
		ok = validStop(raw)
	case "top_k":
		var k int64
		ok = json.Unmarshal(raw, &k) == nil && k >= 0 && k <= math.MaxInt32
	case "min_p":
		ok = numberWithin(raw, 0, 1)
	case "frequency_penalty", "presence_penalty":
		ok = numberWithin(raw, -2, 2)
	case "repetition_penalty":
		ok = numberWithin(raw, 0, 2) && !isZero(raw)
	case "logit_bias":
		var bias map[string]float64
		ok = json.Unmarshal(raw, &bias) == nil && bias != nil && len(bias) <= maxLogitBias
		for token, value := range bias {
			if _, err := strconv.ParseUint(token, 10, 32); err != nil || value < -100 || value > 100 {
				ok = false
			}
		}
	case "response_format":
		var format struct{ Type string }
		if ok = json.Unmarshal(raw, &format) == nil; ok {
			_, ok = catalog.ParseResponseFormat(format.Type)
		}
	}
	if !ok {
		return apierr.InvalidParameter(name + " " + settingShapes[name]).Naming(name)
	}
	return nil
}

var settingShapes = map[string]string{
	"temperature":     "must be a number from 0 to 2.",
	"top_p":           "must be a number from 0 to 1.",
	"seed":            "must be an integer.",
	"stop":            "must be a string or an array of at most 4 strings.",
	"response_format": "must be an object whose type is text, json_object, or json_schema.",

	"top_k":              "must be a whole number from 0 to 2147483647.",
	"min_p":              "must be a number from 0 to 1.",
	"frequency_penalty":  "must be a number from -2 to 2.",
	"presence_penalty":   "must be a number from -2 to 2.",
	"repetition_penalty": "must be a number above 0, up to 2.",
	"logit_bias":         "must be an object of at most 300 token ids, each a whole number, to numbers from -100 to 100.",
}

func numberWithin(raw json.RawMessage, lo, hi float64) bool {
	var f float64
	return json.Unmarshal(raw, &f) == nil && !math.IsNaN(f) && f >= lo && f <= hi
}

func validStop(raw json.RawMessage) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return true
	}
	var many []string
	return json.Unmarshal(raw, &many) == nil && len(many) <= maxStops
}

func isFalse(raw json.RawMessage) bool {
	return isNull(raw) || string(raw) == "false"
}

func isZero(raw json.RawMessage) bool {
	var f float64
	return isNull(raw) || json.Unmarshal(raw, &f) == nil && f == 0
}

func isOne(raw json.RawMessage) bool {
	var f float64
	return isNull(raw) || json.Unmarshal(raw, &f) == nil && f == 1
}

func isEmptyObject(raw json.RawMessage) bool {
	var m map[string]json.RawMessage
	return isNull(raw) || json.Unmarshal(raw, &m) == nil && len(m) == 0
}

func isTextOnly(raw json.RawMessage) bool {
	var m []string
	return isNull(raw) || json.Unmarshal(raw, &m) == nil && slices.Equal(m, []string{"text"})
}

func isTextFormat(raw json.RawMessage) bool {
	var format map[string]json.RawMessage
	if json.Unmarshal(raw, &format) != nil || len(format) != 1 {
		return false
	}
	return string(format["type"]) == `"text"`
}
