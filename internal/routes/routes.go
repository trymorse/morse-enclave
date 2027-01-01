package routes

import (
	"fmt"
	"slices"
	"time"

	"morse/backend/internal/attester"
	"morse/backend/internal/billing/measure"
	"morse/backend/internal/billing/money"
	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
	"morse/backend/internal/enum"
	"morse/backend/internal/plankind"
)

type Provider uint8

const (
	ProviderOpenAI Provider = iota + 1
	ProviderOpenAIResponses
	ProviderAnthropic
	ProviderXAI
	ProviderRunware
	ProviderFal
	ProviderParallel
	ProviderGemini
	ProviderIsoquant
	ProviderWafer
	ProviderNovita
	ProviderMorph
	ProviderDeepInfra
	ProviderSpicyAPI
	ProviderPhalaZDR
	ProviderHeabsy
	ProviderLyber
	ProviderAbliteration
	ProviderRelace
	ProviderBedrock
	ProviderOpenAIImages
	ProviderMorseHosted
)

var providerNames = enum.Names[Provider]{
	ProviderOpenAI:          "openai",
	ProviderOpenAIResponses: "openai-responses",
	ProviderAnthropic:       "anthropic",
	ProviderXAI:             "xai",
	ProviderRunware:         "runware",
	ProviderFal:             "fal",
	ProviderParallel:        "parallel",
	ProviderGemini:          "gemini",
	ProviderIsoquant:        "isoquant",
	ProviderWafer:           "wafer",
	ProviderNovita:          "novita",
	ProviderMorph:           "morph",
	ProviderDeepInfra:       "deepinfra",
	ProviderSpicyAPI:        "spicyapi",
	ProviderPhalaZDR:        "phala-zdr",
	ProviderHeabsy:          "heabsy",
	ProviderLyber:           "lyber",
	ProviderAbliteration:    "abliteration",
	ProviderRelace:          "relace",
	ProviderBedrock:         "bedrock",
	ProviderOpenAIImages:    "openai-images",
	ProviderMorseHosted:     "morse-hosted",
}

func (p Provider) String() string { return providerNames.String(p) }

func ParseProvider(raw string) (Provider, error) {
	if raw == "" {
		return ProviderOpenAI, nil
	}
	p, ok := providerNames.Parse(raw)
	if !ok {
		return 0, fmt.Errorf("provider %q must be one of %s", raw, providerNames.List())
	}
	return p, nil
}

type Route struct {
	Model         string
	ID            catalog.ModelID
	Endpoint      catalog.EndpointID
	Tier          catalog.Tier
	Upstream      Upstream
	BaseURL       string
	Host          string
	UpstreamModel string
	APIKeyEnv     string
	Label         string
	OwnedBy       string
	Lab           string
	OpenWeights   bool
	Uncensored    bool
	BaseModel     catalog.ModelID `json:",omitempty"`
	Method        string          `json:",omitempty"`
	Adult         bool            `json:",omitempty"`
	Retention     catalog.Retention
	ProviderName  string
	Serves        Serves
	Included      *Included
	RequiresPlan  plankind.Kind
	Place         catalog.Place
	Beside        []Route `json:",omitempty"`
	Order         int
	AppOnly       bool
	Pick          bool
	Flag          string      `json:",omitempty"`
	Succeeds      *Succession `json:",omitempty"`
	EHBPKey       []byte      `json:",omitempty"`
	PodSlot       bool        `json:",omitempty"`
}

func (rt Route) Upstreams() []Route {
	return append([]Route{rt}, rt.At(catalog.PlaceFallback, catalog.PlaceUnnamed)...)
}

// why: podpins takes the slots as a built set, since the routes file is read at the edge.
func PodSlots(rts []Route) map[catalog.EndpointID]struct{} {
	slots := map[catalog.EndpointID]struct{}{}
	for _, rt := range rts {
		for _, at := range append([]Route{rt}, rt.Beside...) {
			if at.PodSlot {
				slots[at.Endpoint] = struct{}{}
			}
		}
	}
	return slots
}

func (rt Route) At(places ...catalog.Place) []Route {
	var at []Route
	for _, b := range rt.Beside {
		if slices.Contains(places, b.Place) {
			at = append(at, b)
		}
	}
	return at
}

var VideoStoreEnvs = []string{"VIDEO_STORE_URL", "VIDEO_STORE_ACCESS_KEY_ID", "VIDEO_STORE_SECRET_ACCESS_KEY"}

func (rt Route) UploadsVideo() bool {
	up, vendor := rt.Upstream.(Vendor)
	return vendor && up.Provider == ProviderXAI && rt.Serves.Kind() == catalog.KindVideo
}

func (rt Route) UsesEphemeralRefs() bool {
	up, vendor := rt.Upstream.(Vendor)
	return vendor && up.Provider == ProviderSpicyAPI && (rt.Serves.Kind() == catalog.KindImage || rt.Serves.Kind() == catalog.KindVideo)
}

func EphemeralRefRoutes(rts []Route) []string {
	var names []string
	for _, served := range rts {
		for _, rt := range served.Upstreams() {
			if rt.UsesEphemeralRefs() {
				names = append(names, rt.Model)
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func (rt Route) SealsVideo() bool {
	up, vendor := rt.Upstream.(Vendor)
	return vendor && up.Provider == ProviderSpicyAPI && rt.Serves.Kind() == catalog.KindVideo
}

func (rt Route) StoresSealedVideo() bool { return rt.UploadsVideo() || rt.SealsVideo() }
func SealedClipRoutes(rts []Route) []string {
	var names []string
	for _, served := range rts {
		for _, rt := range served.Upstreams() {
			if rt.StoresSealedVideo() {
				names = append(names, rt.Model)
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// why: each pod slot reaches its pods with its own ingress key, one per origin (MORS-6309's rule), which a release
// may name before the key is kept: a slot whose key is unset sends nothing, and the rest of the routes still load.
func SlotKeyEnvs(rts []Route) []string {
	slot, other := map[string]bool{}, map[string]bool{}
	for _, served := range rts {
		for _, rt := range served.Upstreams() {
			if rt.APIKeyEnv == "" {
				continue
			}
			if rt.PodSlot {
				slot[rt.APIKeyEnv] = true
				continue
			}
			other[rt.APIKeyEnv] = true
		}
	}
	var names []string
	for name := range slot {
		if !other[name] {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

func RequiredEnvs(rts []Route) []string {
	optional := SlotKeyEnvs(rts)
	names := slices.DeleteFunc(KeyEnvs(rts), func(name string) bool { return slices.Contains(optional, name) })
	if len(SealedClipRoutes(rts)) > 0 || len(EphemeralRefRoutes(rts)) > 0 {
		names = append(names, VideoStoreEnvs...)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func KeyEnvs(rts []Route) []string {
	var names []string
	for _, served := range rts {
		for _, rt := range served.Upstreams() {
			if rt.APIKeyEnv != "" {
				names = append(names, rt.APIKeyEnv)
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func (rt Route) ReasoningUncapped() bool {
	up, vendor := rt.Upstream.(Vendor)
	return vendor && up.Provider.ReasoningUncapped()
}

func (rt Route) OutputLimit() chat.LimitKeeping {
	switch up := rt.Upstream.(type) {
	case Attested:
		return attestedCapability(up.Attester).limit
	case Vendor:
		return up.Provider.OutputLimit()
	}
	return chat.KeepsLimit
}

func (rt Route) Hedgeable() bool {
	up, vendor := rt.Upstream.(Vendor)
	return vendor && !rt.SilentWhileReasoning() && !capabilities[up.Provider].slowsTogether
}

func (rt Route) SilentWhileReasoning() bool {
	up, vendor := rt.Upstream.(Vendor)
	return vendor && capabilities[up.Provider].silentWhileReasoning
}

// why: the person waits on a silent call this long before they hear it failed, whatever its route's longest think.
const maxAnswerWait = 10 * time.Minute

func (rt Route) AnswerWait() time.Duration {
	c, ok := ChatOf(rt.Serves)
	if !ok || !rt.SilentWhileReasoning() || c.ReasoningView.Summarizes() || c.HiddenReasoningTPS <= 0 {
		return 0
	}
	// why: a first chunk that waits out hidden reasoning may be as late as the whole output limit thought through at
	// the route's measured rate. Zero asks for no wait of the route's own.
	return min(time.Duration(c.MaxOutputTokens)*time.Second/time.Duration(c.HiddenReasoningTPS), maxAnswerWait)
}

type Upstream interface {
	fmt.Stringer
	check(Route) error
}

type Vendor struct{ Provider Provider }

type Attested struct{ Attester *attester.Vendor }

func (v Vendor) String() string   { return "provider " + v.Provider.String() }
func (a Attested) String() string { return "attester " + a.Attester.Name }

type Serves interface{ Kind() catalog.Kind }

type Chat struct {
	catalog.ChatTerms
	Price              money.Price
	Markup             money.Markup
	DecodeMaxTPS       int
	PrefillTPS         int
	Tokenizer          string
	HiddenReasoningTPS int
	OpenRouterID       string
}

func (c Chat) reasons() bool { return len(c.ReasoningEfforts) > 0 || c.AlwaysReasons }

func ChatOf(s Serves) (Chat, bool) {
	c, ok := s.(Chat)
	return c, ok
}

func (c Chat) ThinkingTerms() measure.ThinkingTerms {
	return measure.ThinkingTerms{Seed: c.HiddenReasoningTPS, DecodeMax: c.DecodeMaxTPS}
}

type Image struct{ Price money.MediaPrice }

type Video struct{ Price money.MediaPrice }

type PerCall struct {
	Call  catalog.Kind
	Price money.Micros
}

func (c Chat) Billed() money.Price { return c.Markup.Price(c.Price) }

func (Chat) Kind() catalog.Kind      { return catalog.KindChat }
func (Image) Kind() catalog.Kind     { return catalog.KindImage }
func (Video) Kind() catalog.Kind     { return catalog.KindVideo }
func (c PerCall) Kind() catalog.Kind { return c.Call }
