package routes

import (
	"encoding/json"
	"errors"

	"morse/backend/internal/billing/money"
	"morse/backend/internal/catalog"
)

type common struct {
	Model         string       `json:"model"`
	Tier          string       `json:"tier"`
	Attester      string       `json:"attester"`
	BaseURL       string       `json:"base_url"`
	EHBPKey       string       `json:"ehbp_key"`
	PodSlot       bool         `json:"pod_slot"`
	UpstreamModel string       `json:"upstream_model"`
	APIKeyEnv     string       `json:"api_key_env"`
	Provider      string       `json:"provider"`
	ProviderName  string       `json:"provider_name"`
	Label         string       `json:"label"`
	OwnedBy       string       `json:"owned_by"`
	Lab           string       `json:"lab"`
	OpenWeights   bool         `json:"open_weights"`
	Uncensored    bool         `json:"uncensored"`
	BaseModel     string       `json:"base_model"`
	Method        string       `json:"method"`
	Adult         bool         `json:"adult"`
	Retention     string       `json:"retention"`
	Kind          catalog.Kind `json:"kind"`
	Included      *Included    `json:"included"`
	RequiresPlan  string       `json:"requires_plan"`
	AppOnly       bool         `json:"app_only"`
	Picks         []string     `json:"picks"`
	Flag          string       `json:"flag"`
	Succeeds      *Succession  `json:"succeeds"`
}

type marked struct {
	Markup json.RawMessage `json:"markup"`
}

func (m marked) markup(defaultMarkup money.Markup) (money.Markup, error) {
	if m.Markup == nil {
		return defaultMarkup, nil
	}
	k, err := money.ParseMarkup(string(m.Markup))
	if err != nil {
		return 0, errors.New("markup must be a number from 1 to 10 with at most four decimal places")
	}
	return k, nil
}

type chatRoute struct {
	common
	marked
	catalog.Fixes
	Price                  *tokenPrice `json:"price"`
	MaxOutputTokens        int         `json:"max_output_tokens"`
	DefaultMaxTokens       int         `json:"default_max_tokens"`
	DefaultReasoningEffort string      `json:"default_reasoning_effort"`
	ReasoningEfforts       []string    `json:"reasoning_efforts"`
	AlwaysReasons          bool        `json:"always_reasons"`
	InputModalities        []string    `json:"input_modalities"`
	Video                  *videoTerms `json:"video"`
	ContextTokens          int         `json:"context_tokens"`
	CompactAtTokens        int         `json:"compact_at_tokens"`
	Tokenizer              string      `json:"tokenizer"`
	OpenRouterID           string      `json:"openrouter_id"`
	HidesReasoning         bool        `json:"hides_reasoning"`
	SummarizesReasoning    bool        `json:"summarizes_reasoning"`
	Tools                  *bool       `json:"tools"`
	NativeTools            bool        `json:"native_tools"`
	Characters             *bool       `json:"characters"`
	ResponseFormats        []string    `json:"response_formats"`
	Sampling               []string    `json:"sampling"`
	FixedTemperature       *float64    `json:"fixed_temperature"`
	DefaultTemperature     *float64    `json:"default_temperature"`
	NoTopP                 bool        `json:"no_top_p"`
	NoStop                 bool        `json:"no_stop"`
	HiddenReasoningTPS     int         `json:"hidden_reasoning_tps"`
	DecodeMaxTPS           int         `json:"decode_max_tps"`
	PrefillTPS             int         `json:"prefill_tps"`
	Quantization           string      `json:"quantization"`
}

type videoTerms struct {
	MaxClips         int `json:"max_clips"`
	MaxBytes         int `json:"max_bytes"`
	MaxTokensPerClip int `json:"max_tokens_per_clip"`
}

type imageRoute struct {
	common
	marked
	Price *imagePrice `json:"price"`
}

type videoRoute struct {
	common
	marked
	Price *videoPrice `json:"price"`
}

type callRoute struct {
	common
	Price *callPrice `json:"price"`
}

type tokenPrice struct {
	PromptMicrosPerMTok           *money.Micros `json:"prompt_micros_per_mtok"`
	CachedPromptMicrosPerMTok     *money.Micros `json:"cached_prompt_micros_per_mtok"`
	CacheWritePromptMicrosPerMTok *money.Micros `json:"cache_write_prompt_micros_per_mtok"`
	CompletionMicrosPerMTok       *money.Micros `json:"completion_micros_per_mtok"`
	FromPromptTokens              int           `json:"from_prompt_tokens"`
	LongContext                   *tokenPrice   `json:"long_context"`
}

type imagePrice struct {
	HoldMicrosPerImage             *money.Micros           `json:"hold_micros_per_image"`
	HoldMicrosPerImageByResolution map[string]money.Micros `json:"hold_micros_per_image_by_resolution"`
	HoldMicrosPerReference         *money.Micros           `json:"hold_micros_per_reference"`
}

type videoPrice struct {
	HoldMicrosPerSecond                           *money.Micros           `json:"hold_micros_per_second"`
	HoldMicrosPerSecondByResolution               map[string]money.Micros `json:"hold_micros_per_second_by_resolution"`
	HoldMicrosPerSecondWithReferencesByResolution map[string]money.Micros `json:"hold_micros_per_second_with_references_by_resolution"`
	HoldMicrosPerReferencePicture                 *money.Micros           `json:"hold_micros_per_reference_picture"`
	FreeReferencePictures                         int                     `json:"free_reference_pictures"`
}

type callPrice struct {
	MicrosPerCall *money.Micros `json:"micros_per_call"`
}

type Included struct {
	From       string `json:"from"`
	Quota      string `json:"quota"`
	Characters bool   `json:"characters"`
}
