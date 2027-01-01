package catalog

import (
	"encoding/json"
	"fmt"
	"strings"

	"morse/backend/internal/enum"
)

type ModelID string

type EndpointID string

const EndpointIDPattern = `^[a-z0-9][a-z0-9-]{0,31}$`

type Tier uint8

const (
	Anon Tier = iota + 1
	Private
	TEE
	E2EE
)

const OnBehalfTier = TEE

func OnBehalf(aliased bool, t Tier, sealsBody bool) (Tier, bool) {
	return OnBehalfTier, t.Sealed() && !sealsBody && !aliased
}

var tierNames = enum.Names[Tier]{Anon: "anon", Private: "private", TEE: "tee", E2EE: "e2ee"}

func ParseTier(name string) (Tier, error) {
	t, ok := tierNames.Parse(name)
	if !ok {
		return 0, fmt.Errorf("tier %q must be one of %s", name, TierNames())
	}
	return t, nil
}

// why: api.morseinference.com once named private "zdr" and its callers still send it, so every field a caller writes
// a tier in takes that name; no answer writes it, and routes files do not take it.
func ParseAskedTier(name string) (Tier, error) {
	if name == "zdr" {
		return Private, nil
	}
	return ParseTier(name)
}

func (t Tier) Valid() bool { return tierNames.Valid(t) }

func (t Tier) String() string { return tierNames.String(t) }

func (t Tier) MarshalText() ([]byte, error) { return tierNames.MarshalText(t) }

func (t *Tier) UnmarshalText(text []byte) error {
	tier, err := ParseTier(string(text))
	if err != nil {
		return err
	}
	*t = tier
	return nil
}

type tierTerms struct {
	attested bool
	sealed   bool
}

var tierTable = [...]tierTerms{
	Anon:    {},
	Private: {},
	TEE:     {attested: true},
	E2EE:    {attested: true, sealed: true},
}

func Tiers() []Tier { return tierNames.Values() }

func TierNames() string { return tierNames.List() }

func (t Tier) Attested() bool { return t.Valid() && tierTable[t].attested }

func (t Tier) Sealed() bool { return t.Valid() && tierTable[t].sealed }

func (t Tier) Serves(k Kind) bool {
	return t.Valid() && (!t.Attested() || k.Attestable() && (!t.Sealed() || k.Sealable()))
}

type Relay uint8

const (
	Plaintext Relay = iota + 1
	Verbatim
)

func (r Relay) Validate(tier Tier) error {
	switch {
	case r == Plaintext && tier.Sealed():
		return fmt.Errorf("is tier %s and serves a plaintext provider, which cannot relay the client's sealed body", tier)
	case r == Verbatim && !tier.Sealed():
		return fmt.Errorf("is tier %s and relays verbatim, which only tier %s serves", tier, E2EE)
	}
	return nil
}

type Kind uint8

const (
	KindChat Kind = iota
	KindImage
	KindVideo
	KindSearch
	KindFetch
	KindResearch
	KindTranscription
	KindSpeech
)

var kindNames = enum.Names[Kind]{KindChat: "chat", KindImage: "image", KindVideo: "video", KindSearch: "search", KindFetch: "fetch", KindResearch: "research", KindTranscription: "transcription", KindSpeech: "speech"}

type kindTerms struct {
	attestable bool
	sealable   bool
}

var kindTable = [...]kindTerms{
	KindChat:          {attestable: true, sealable: true},
	KindTranscription: {attestable: true, sealable: true},
}

func (k Kind) Attestable() bool { return int(k) < len(kindTable) && kindTable[k].attestable }

func (k Kind) Sealable() bool { return int(k) < len(kindTable) && kindTable[k].sealable }

func (k Kind) String() string { return kindNames.String(k) }

func Kinds() []Kind { return kindNames.Values() }

func (k Kind) MarshalText() ([]byte, error) { return kindNames.MarshalText(k) }

func (k *Kind) UnmarshalText(text []byte) error {
	kind, ok := kindNames.Parse(string(text))
	if !ok {
		return fmt.Errorf("kind %q must be one of %s", text, kindNames.List())
	}
	*k = kind
	return nil
}

type Retention uint8

const (
	RetentionVendor Retention = iota + 1
	RetentionZDR
)

var retentionNames = enum.Names[Retention]{RetentionVendor: "vendor", RetentionZDR: "zdr"}

func ParseRetention(name string) (Retention, error) {
	r, ok := retentionNames.Parse(name)
	if !ok {
		return 0, fmt.Errorf("retention %q must be %s or %s", name, RetentionVendor, RetentionZDR)
	}
	return r, nil
}

func (r Retention) String() string { return retentionNames.String(r) }

func (r Retention) MarshalText() ([]byte, error) { return retentionNames.MarshalText(r) }

type Modality uint8

const (
	ModalityText Modality = iota
	ModalityImage
	ModalityVideo
)

var modalityNames = enum.Names[Modality]{ModalityText: "text", ModalityImage: "image", ModalityVideo: "video"}

func (m Modality) String() string { return modalityNames.String(m) }

type ReasoningView uint8

const (
	ReasoningShown ReasoningView = iota
	ReasoningHidden
	ReasoningSummarized
)

var reasoningViewNames = enum.Names[ReasoningView]{ReasoningShown: "shown", ReasoningHidden: "hidden", ReasoningSummarized: "summarized"}

func (v ReasoningView) Hides() bool { return v == ReasoningHidden || v == ReasoningSummarized }

func (v ReasoningView) Summarizes() bool { return v == ReasoningSummarized }

func (v ReasoningView) String() string { return reasoningViewNames.String(v) }

func (v ReasoningView) MarshalText() ([]byte, error) { return reasoningViewNames.MarshalText(v) }

type VideoTerms struct {
	MaxClips         int
	MaxBytes         int
	MaxTokensPerClip int
}

func (v VideoTerms) Declared() bool { return v.MaxClips > 0 }

type ChatTerms struct {
	MaxOutputTokens        int
	DefaultMaxTokens       int
	DefaultReasoningEffort string
	ReasoningEfforts       []string
	AlwaysReasons          bool
	Inputs                 Inputs
	Video                  VideoTerms
	ContextTokens          int
	CompactAtTokens        int
	ReasoningView          ReasoningView
	Quantization           Quantization
	NoCharacters           bool
	NoNSFW                 bool
	NativeTools            bool
	ResponseFormats        ResponseFormats
	Sampling               Sampling
	FixedTemperature       *float64
	DefaultTemperature     *float64
	NoTopP                 bool
	NoStop                 bool
	Fixes
}

type Fixes struct {
	AnswersInReasoning  bool `json:"answers_in_reasoning"`
	ReasoningInContent  bool `json:"reasoning_in_content"`
	ThinkingOffSwitch   bool `json:"thinking_off_switch"`
	ToolCallsFinishStop bool `json:"tool_calls_finish_stop"`
	RefusesForcedTool   bool `json:"refuses_forced_tool_choice"`
	NoTools             bool `json:"-"`
}

type Inputs uint8

func ParseInputs(names []string) (Inputs, error) {
	if names == nil {
		return 0, nil
	}
	var named Inputs
	for _, name := range names {
		m, ok := modalityNames.Parse(name)
		switch {
		case !ok:
			return 0, fmt.Errorf("input_modalities names %q, and each must be one of %s", name, modalityNames.List())
		case named&(1<<m) != 0:
			return 0, fmt.Errorf("input_modalities names %s twice", m)
		}
		named |= 1 << m
	}
	if named&(1<<ModalityText) == 0 {
		return 0, fmt.Errorf("input_modalities must include %s, which every chat model reads", ModalityText)
	}
	return named &^ (1 << ModalityText), nil
}

func (in Inputs) Reads(m Modality) bool {
	return m == ModalityText || modalityNames.Valid(m) && in&(1<<m) != 0
}

func (in Inputs) TextOnly() bool { return in == 0 }

func (in Inputs) Names() []string {
	var names []string
	for i, name := range modalityNames {
		if in.Reads(Modality(i)) {
			names = append(names, name)
		}
	}
	return names
}

func (in Inputs) String() string { return strings.Join(in.Names(), ", ") }

func (in Inputs) MarshalJSON() ([]byte, error) { return json.Marshal(in.Names()) }

// why: .invalid is reserved (RFC 6761), so no resolver answers it and a slot no signed pod list fills is never dialled.
const podSlotSuffix = ".pod-slot.invalid"

func PodSlotBase(endpoint EndpointID) string { return "https://" + string(endpoint) + podSlotSuffix }

func IsPodSlotHost(host string) bool { return strings.HasSuffix(strings.ToLower(host), podSlotSuffix) }
