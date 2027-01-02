package worker

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"morse/backend/internal/affinity"
	"morse/backend/internal/apierr"
	"morse/backend/internal/attested"
	"morse/backend/internal/billing/measure"
	"morse/backend/internal/billing/money"
	"morse/backend/internal/catalog"
	"morse/backend/internal/charactercheck"
	"morse/backend/internal/chat"
	"morse/backend/internal/enum"
	"morse/backend/internal/frameconsent"
	"morse/backend/internal/health"
	"morse/backend/internal/jobs"
	"morse/backend/internal/media"
	"morse/backend/internal/morsereceipt"
	"morse/backend/internal/morsetee"
	"morse/backend/internal/plans/limits"
	"morse/backend/internal/promptcheck"
	"morse/backend/internal/upstream"
)

// A Worker admits a request, then runs or submits it once under the relay's grant.
//
// Run and Submit answer every call with one reply and its measurement. A handle the worker cannot run, because
// it is unknown, already ran, or took another family's grant, or because a relay's worker refused the call
// with a reply of its own, gets a 503 and a failed, unserved measurement. A relay whose worker never answered,
// or whose answer was lost after it began, panics with http.ErrAbortHandler, so the relay's server drops the
// client's connection, and the relay settles at the hold, or by the job once the vendor accepted it.
type Worker interface {
	TaskWorker
	Open(ctx context.Context, o Opening) (Admission, error)
	OpenSealed(ctx context.Context, o SealedOpening) (SealedAdmission, error)
	ReopenSealed(ctx context.Context, h Handle, o SealedOpening) (SealedAdmission, error)
	Run(ctx context.Context, h Handle, g Grant, reply http.ResponseWriter) Measured
	// Submit runs a job's handle in two phases: the vendor's acceptance goes to accepted, which the relay
	// returns from once it holds the job, and only then does the queued reply go out.
	Submit(ctx context.Context, h Handle, g JobGrant, reply http.ResponseWriter, accepted func(media.Submitted)) Measured
	Cut(h Handle, reason measure.Cut)
	Poll(ctx context.Context, route, vendorID string) (jobs.Poll, error)
	SealClip(ctx context.Context, route, ticket string) error
	Discard(ctx context.Context, route, vendorID string) error
	CheckCharacter(ctx context.Context, text string) (charactercheck.Scores, error)
	Attestation(ctx context.Context) (Attested, error)
	// The vendor evidence a client may audit: an attestation report for its nonce, in the format it asked for
	// where the route serves one, a receipt, and the attested sessions a gateway lists and serves. A vendor
	// error the client may be told about comes back as an apierr.Error; any other error is the relay's to
	// report.
	Attest(ctx context.Context, v Vendor, nonce string, f Format) (chat.Attestation, error)
	Receipt(ctx context.Context, v Vendor, id string) (json.RawMessage, error)
	Session(ctx context.Context, v Vendor, id string) (json.RawMessage, error)
	Sessions(ctx context.Context, v Vendor) ([]chat.ListedSession, error)
	Unpinned(ctx context.Context) (Unpinned, error)
	TakeMorseHostEvents(ctx context.Context, req MorseHostEventsRequest) (morsetee.EventBatch, error)
}

type Unpinned struct {
	Releases       []attested.UnpinnedRelease `json:"releases"`
	VendorPins     *VendorPinsLag             `json:"vendor_pins,omitempty"`
	VendorPinsMode string                     `json:"vendor_pins_mode,omitempty"`
	RoutesData     *RoutesData                `json:"routes_data,omitempty"`
	PromptChecks   *PromptChecks              `json:"prompt_checks,omitempty"`
}

type PromptChecks struct {
	Worker string              `json:"worker"`
	Totals []promptcheck.Total `json:"totals"`
}

type RoutesData struct {
	Worker          string `json:"worker"`
	Mode            string `json:"mode"`
	BootSHA256      string `json:"boot_sha256"`
	Outcome         string `json:"outcome,omitempty"`
	Refusal         string `json:"refusal,omitempty"`
	Reason          string `json:"reason,omitempty"`
	Sequence        uint64 `json:"sequence,omitempty"`
	StatementSHA256 string `json:"statement_sha256,omitempty"`
	FileSHA256      string `json:"file_sha256,omitempty"`
	SameAsBoot      bool   `json:"same_as_boot,omitempty"`
}

type VendorPinsLag struct {
	Worker string        `json:"worker"`
	Newest uint64        `json:"newest"`
	Taken  uint64        `json:"taken"`
	Behind time.Duration `json:"behind"`
}

type Format uint8

const (
	FormatReport Format = iota
	// FormatV3 is Tinfoil's v3 document for the nonce, with AMD's collateral.
	FormatV3
	// FormatV3Code is the v3 document with the router's sigstore-code collateral kept.
	FormatV3Code
	FormatPerServer
)

// Framing is what the proxy puts around a chat once it checked the caller may have it: a launch character's
// prompt, or the rules for one of the user's own characters (never both), and the character writer's examples.
type Framing struct {
	Launch  *chat.Launch
	Own     *chat.OwnFrame
	Writing *chat.Writing
}

type Opening struct {
	Method string
	Path   string
	Query  string
	Header http.Header
	Body   io.Reader
	Cast   chat.Cast
	Framing
	KeyCaller        bool
	KeyFloor         catalog.Tier
	PhalaE2EEV21     bool
	ModelFallbacks   bool
	UltraPodSettings bool
	Ultra1214Cutover bool
	Replacements     map[string]string
	// PrivacyVeil is the relay's word on a chat's Veil. A sealed chat's own ask comes from its head, in veilHead and
	// veilPartition, where the relay can't reach it.
	PrivacyVeil VeilOpening
	// KeySettings is whether the calling API key lets its chats' request settings reach the model host.
	KeySettings bool
	// why: the API name the inference door says the caller used picks the console a refusal links to. The worker maps
	// it to one of a fixed few consoles itself, so the relay can pick between them but never write a link of its own.
	CallerHost    string
	Country       string
	rawBody       []byte
	reopen        *sealedReopen
	cachedChat    *cachedChat
	direct        *DirectSink
	cek           *[32]byte
	veilHead      json.RawMessage
	creditsOnly   bool
	veilPartition string
	clipKey       string
	receiptNonce  string
	ctx           context.Context
}

func (o Opening) inEnclave() bool { return o.cek != nil || o.direct != nil }

func ContentHeaders(from http.Header) http.Header {
	to := http.Header{}
	names := []string{"Content-Type", morsereceipt.HeaderReceiptNonce}
	for _, s := range schemesNarrowestFirst {
		names = append(names, s.Headers...)
	}
	for _, name := range names {
		if values := from.Values(name); len(values) > 0 {
			to[http.CanonicalHeaderKey(name)] = values
		}
	}
	return to
}

type Handle struct{ id uint64 }

type Admission interface {
	Handle() Handle
	kind() admissionKind
}

type admitted struct{ handle Handle }

func (a admitted) Handle() Handle { return a.handle }

func (a *admitted) take(h Handle) { a.handle = h }

type ChatFallback struct {
	Model              catalog.ModelID
	Candidates         []catalog.EndpointID
	LastResort         []catalog.EndpointID `json:",omitempty"`
	PodExcludedBy      PodExclusion         `json:",omitzero"`
	OnBehalf           bool                 `json:",omitempty"`
	VideoTokensPerClip int                  `json:",omitempty"`
	RequestedAt        int                  `json:",omitempty"`
}

type ChatAdmission struct {
	admitted
	Model          catalog.ModelID
	Candidates     []catalog.EndpointID
	LastResort     []catalog.EndpointID `json:",omitempty"`
	PodExcludedBy  PodExclusion         `json:",omitzero"`
	Fallbacks      []ChatFallback       `json:",omitempty"`
	PrimaryRefusal *apierr.Error        `json:",omitempty"`
	// Affinity is the conversation digest of an unsealed sk_ request (affinity.DigestOf), and zero for every other
	// request.
	Affinity  affinity.Digest `json:",omitzero"`
	ByOpening bool            `json:",omitempty"`
	// why: MORS-5968. AppChat is affinity.AppChat of a sealed app chat's random id, which only Ultra pod placement reads.
	AppChat     affinity.Digest `json:",omitzero"`
	MaxPrice    money.PriceCap  `json:",omitzero"`
	OnBehalf    bool
	PromptSize  int
	PromptBytes limits.Kibibytes
	// why: the proxy uses this NFC text-only message count to bound template overhead on unnamed hosts with
	// narrower windows than their named endpoints. It is zero if no such candidate survives with room for the prompt.
	TextMessages int
	// PromptCounted is true when every part of every message is text, so PromptBytes counts all the model reads.
	PromptCounted bool
	OutputAsked   int
	Stream        bool
	Compaction    bool
	Tag           bool
	Character     chat.Character
	// PrivacyVeil is set when the chat asked for the Veil, which scans it when it runs.
	PrivacyVeil *VeilAdmission `json:",omitempty"`
	CreditsOnly bool           `json:",omitempty"`
	SealedNonce string         `json:",omitempty"`
	// why: a sealed Phala chat's pinned session ids reach the gateway, never the model, so the prompt estimate and
	// its hold leave them out; PromptSize keeps them, since it bounds what a smaller host must carry.
	PinBytes int `json:",omitempty"`
	// why: Phala and NEAR send sealed message text as hex, so the hold and prompt bound decode it before sizing tokens.
	SealedHexBytes int `json:",omitempty"`
	// why: NEAR version 4 seals the whole request including max_tokens, so settlement bills the vendor count or delivered
	// events even past the claimed hold.
	Enveloped          bool `json:",omitempty"`
	Attachments        int  `json:",omitempty"`
	AttachmentBytes    int  `json:",omitempty"`
	VideoClips         int  `json:",omitempty"`
	VideoTokensPerClip int  `json:",omitempty"`
	// why: the proxy logs these setting names on a refused chat's line, so they stay empty for a sealed chat and one
	// opened in the enclave, whose body the proxy never saw, and carry no value.
	SettingNames []string `json:",omitempty"`
}

func (a ChatAdmission) HeldPrompt() int {
	other := max(a.Attachments-a.VideoClips, 0)
	videoPerClip := a.VideoTokensPerClip
	if videoPerClip <= 0 {
		videoPerClip = measure.AttachmentTokens
	}
	return max(a.PromptSize-a.PinBytes-a.SealedHexBytes+hex.DecodedLen(a.SealedHexBytes)-a.AttachmentBytes, 0) + other*measure.AttachmentTokens + a.VideoClips*videoPerClip
}

func (ChatAdmission) kind() admissionKind { return admitsChat }

type MediaAdmission struct {
	admitted
	Route      string
	Units      int
	References int
	Resolution string                `json:",omitempty"`
	Frames     []frameconsent.Digest `json:",omitempty"`
	PromptAsk  bool                  `json:",omitempty"`
}

func (MediaAdmission) kind() admissionKind { return admitsMedia }

type CallAdmission struct {
	admitted
	Route string
}

func (CallAdmission) kind() admissionKind { return admitsCall }

type ReadAdmission struct {
	admitted
	JobID string
}

func (ReadAdmission) kind() admissionKind { return admitsRead }

type LookupAdmission struct {
	admitted
	Limit  limits.SharedLimit
	Cached bool
	Map    bool `json:",omitempty"`
}

func (LookupAdmission) kind() admissionKind { return admitsLookup }

type Grant interface{ kind() grantKind }

type ScheduledPod struct {
	Endpoint         catalog.EndpointID
	AcceptsWaitField bool
}

type PodGrant struct {
	Supported []ScheduledPod
	KeepOnPod bool
	// why: MORS-5750. A pod hands a pod-only call back explicitly, after its wait or sooner when its fair queue is full,
	// so that hand-back ends the call with no busy retry and no vendor; any other pod failure still fails over.
	PodOnly bool `json:",omitempty"`
	// why: MORS-8161's heavy-on-host rule. The pod's hand-back ends the walk with no busy retry and no vendor and defers
	// the reply, so the relay judges the account by its own running calls at the hand-back and has 429 written or reruns
	// the vendors; the pod schedules the call as any other, and any other pod failure fails over.
	EndsOnHandBack bool   `json:",omitempty"`
	Lane           string `json:",omitempty"`
}

// why: omitzero drops the grant from the worker wire when this answers true, so it reads every field.
func (g PodGrant) IsZero() bool {
	return len(g.Supported) == 0 && !g.KeepOnPod && !g.PodOnly && !g.EndsOnHandBack && g.Lane == ""
}

type ChatGrant struct {
	Endpoints []catalog.EndpointID
	// why: tried after Endpoints only when every try there was a pod slot refusing the call unsent, so a sent busy or
	// failed call keeps its ordinary retries and these carriers' circuits keep their cooldown.
	SlotBackups  []catalog.EndpointID `json:",omitempty"`
	PromptBound  int
	OutputLimit  int
	ReasoningCap int
	Budgeted     bool
	// why: AccountAlias is the same on every call of one account, and says nothing else of it. It keeps the wire name it
	// had when it stood for one turn, so a relay and a worker of different releases still agree.
	AccountAlias string `json:"TurnKey,omitempty"`
	RetryAlone   bool   `json:",omitempty"`
	Figures      measure.RouteFigures
	Sample       bool
	CacheKeys    map[catalog.EndpointID]string `json:",omitempty"`
	CacheSalt    string                        `json:",omitempty"`
	// why: the salt of a TEE route, apart from a pod's, which waits for a switch. No WireVersion bump: with an older
	// worker or relay the secret is missing, and a Morse GPU host refuses that chat.
	CacheSecret     string                        `json:",omitempty"`
	Pods            map[catalog.EndpointID]string `json:",omitempty"`
	PodDefaults     bool                          `json:",omitempty"`
	PodScheduling   PodGrant                      `json:",omitzero"`
	PreAdmit        []catalog.EndpointID          `json:",omitempty"`
	CompressRequest []catalog.EndpointID          `json:",omitempty"`
	RetriesBusy     []catalog.EndpointID          `json:",omitempty"`
	// why: tells the GPU host this chat may be turned away for the slots it keeps for Abliterated, since the next
	// endpoint takes it. It is no PodGrant field because a non-zero PodGrant stops a silent try from being raced.
	YieldsSlot bool           `json:",omitempty"`
	KeyPrice   *money.Price   `json:",omitempty"`
	VeilPrice  money.VeilRate `json:",omitempty"`
	// why: a validation run on a dev server pays for each vendor request, so the relay may ask that one accepted post
	// reach a vendor at most once; a worker that does not allow it refuses the post rather than run it without the cap.
	OneAttempt     bool `json:",omitempty"`
	UseKeyPool     bool `json:",omitempty"`
	EnclaveReceipt bool `json:",omitempty"`
	CandidateIndex int  `json:",omitempty"`
	DeferRefusal   bool `json:",omitempty"`
	// why: MORS-8161's heavy-on-host refusal, which the relay decides after a deferred hand-back; the worker writes it
	// on the same handle through its own dialect, seal and door writers, so every caller gets it in its own framing.
	Answer *HeldRefusal `json:",omitempty"`
}

func (ChatGrant) kind() grantKind { return grantsChat }

type MediaGrant struct {
	Units           int
	ConsentedFrames []frameconsent.Digest `json:",omitempty"`
	PromptCheck     bool                  `json:",omitempty"`
	StoreBuild      bool                  `json:",omitempty"`
	UseKeyPool      bool                  `json:",omitempty"`
	RefSlots        []media.RefSlot       `json:",omitempty"`
}

func (MediaGrant) kind() grantKind { return grantsMedia }

type CallGrant struct {
	UseKeyPool bool `json:",omitempty"`
}

func (CallGrant) kind() grantKind { return grantsCall }

type JobGrant struct {
	ID              string
	CreatedAt       time.Time
	Deadline        time.Time
	UploadURL       string
	ConsentedFrames []frameconsent.Digest `json:",omitempty"`
	PromptCheck     bool                  `json:",omitempty"`
	StoreBuild      bool                  `json:",omitempty"`
	RefSlots        []media.RefSlot       `json:",omitempty"`
}

type VideoReadGrant struct {
	Route      string
	Output     media.Output
	StoreBuild bool   `json:",omitempty"`
	Holder     string `json:",omitempty"`
}

func (VideoReadGrant) kind() grantKind { return grantsVideoRead }

type ResearchReadGrant struct {
	Route     string
	VendorID  string
	Status    jobs.Status
	Failure   jobs.Failure
	CreatedAt time.Time
}

func (ResearchReadGrant) kind() grantKind { return grantsResearchRead }

type ResearchEventsGrant struct {
	Route    string
	VendorID string
	Status   jobs.Status
}

func (ResearchEventsGrant) kind() grantKind { return grantsResearchEvents }

type LookupGrant struct{}

func (LookupGrant) kind() grantKind { return grantsLookup }

// Measured is one run's outcome. Endpoint is the endpoint that served or was tried last, and Health is that try's,
// with Retries counting every extra call of the whole walk, each try's own plus one per move, and Hedges summed.
// FailedOver lists each other endpoint the walk tried that failed before it began the client's reply, with an
// outcome that FailsOver, in the order they ended. VendorWait is the vendors' time before a streamed reply's first
// byte: from the walk's first call to the serving call's first byte. It is zero for a reply that did not stream, whose
// first byte the relay sees only once the vendor has finished. Lingers says the walk ended with another endpoint's
// try still running, and Late, when not nil, yields each such try that fails over as it ends and is closed once all
// have ended.
type Measured struct {
	measure.Measurement
	Cut               measure.Cut
	Served            bool
	Delivered         int
	Downloaded        bool
	Cost              money.Reported
	SealedStatusClass int
	SealedStatus      int    `json:",omitempty"`
	SealedCode        string `json:",omitempty"`
	Health            health.Observation
	ResultRefused     string `json:",omitempty"`
	Follow            Follow
	Unsampled         bool                `json:"-"`
	Refusal           measure.RefusalCode `json:",omitempty"`
	Endpoint          catalog.EndpointID  `json:",omitempty"`
	// Unserved is a chat that no host served or began to reply to: the last endpoint tried failed before the client
	// saw a status, with an outcome that fails over and is not its own refusal to attest, and no cut ended it. A host's
	// refusal of the request, a prompt too long for its window among them, an unattested endpoint, and a cut before
	// the first byte are not unserved. Endpoint then names only the last one tried, which its health and breaker still
	// count.
	Unserved bool `json:",omitempty"`
	Deferred bool `json:",omitempty"`
	// why: a deferred refusal is the answer when no later model is left to run, so the gateway sends it as this call
	// would have, with its retry wait.
	DeferredRefusal *HeldRefusal `json:",omitempty"`
	// why: the worker's word that it wrote the grant's Answer; a run that never reached it, or failed on the way, leaves
	// this false, and the relay then records no heavy-on-host refusal.
	Answered        bool                `json:",omitempty"`
	FailedOver      []Try               `json:",omitempty"`
	VendorWait      time.Duration       `json:",omitempty"`
	PrivacyVeil     *VeilMeasure        `json:",omitempty"`
	PromptCheck     *promptcheck.Down   `json:",omitempty"`
	Late            <-chan Try          `json:"-"`
	Lingers         bool                `json:",omitempty"`
	Counted         <-chan Count        `json:"-"`
	Timing          *RunTiming          `json:",omitempty"`
	MorseReceipt    *chat.ProvenReceipt `json:",omitempty"`
	EffortAsked     string              `json:",omitempty"`
	EffortForwarded string              `json:",omitempty"`
	// why: no WireVersion bump. A relay that does not know these keeps no record of the call, as it did before them.
	Requests      []ProviderRequest        `json:",omitempty"`
	MoreRequests  bool                     `json:",omitempty"`
	LaterRequests <-chan []ProviderRequest `json:"-"`
}

type HeldRefusal struct {
	Error apierr.Error
	Wait  time.Duration `json:",omitempty"`
}

type RunTiming struct {
	Queued      time.Duration `json:",omitempty"`
	FirstAnswer time.Duration `json:",omitempty"`
	Legs        []Leg         `json:",omitempty"`
}

type Leg struct {
	Endpoint  catalog.EndpointID
	Role      LegRole
	Won       bool               `json:",omitempty"`
	FirstByte time.Duration      `json:",omitempty"`
	Silent    time.Duration      `json:",omitempty"`
	Call      upstream.CallTimes `json:",omitzero"`
}

type LegRole string

const (
	RolePrimary   LegRole = "primary"
	RoleFailover  LegRole = "failover"
	RoleHedge     LegRole = "hedge"
	RoleRetry     LegRole = "retry"
	RoleSelfHedge LegRole = "self_hedge"
)

var LegRoles = []LegRole{RolePrimary, RoleFailover, RoleHedge, RoleRetry, RoleSelfHedge}

type Try struct {
	Endpoint catalog.EndpointID
	Health   health.Observation
}

// VeilWait is the time a streamed reply's Privacy Veil spent scanning before the first vendor call: the worker's
// time, which the relay's clock would otherwise count as its own overhead.
func (m Measured) VeilWait() time.Duration {
	if m.PrivacyVeil == nil || m.VendorWait <= 0 {
		return 0
	}
	return time.Duration(m.PrivacyVeil.Millis) * time.Millisecond
}

type Follow uint8

const (
	FollowNone Follow = iota
	FollowCount
	FollowSample
)

var followNames = enum.Names[Follow]{FollowNone: "none", FollowCount: "count", FollowSample: "sample"}

func (f Follow) MarshalText() ([]byte, error) { return followNames.MarshalText(f) }

func (f *Follow) UnmarshalText(text []byte) error { return followNames.UnmarshalText(f, text) }

type PodExclusion uint8

const (
	PodNotExcluded PodExclusion = iota
	PodExcludedByQuantization
	PodExcludedBySampling
)

var podExclusionNames = enum.Names[PodExclusion]{
	PodExcludedByQuantization: "quantization",
	PodExcludedBySampling:     "sampling",
}

func (e PodExclusion) MarshalText() ([]byte, error) {
	if e == PodNotExcluded {
		return nil, nil
	}
	return podExclusionNames.MarshalText(e)
}

func (e *PodExclusion) UnmarshalText(text []byte) error {
	if len(text) == 0 {
		*e = PodNotExcluded
		return nil
	}
	return podExclusionNames.UnmarshalText(e, text)
}

type Count struct {
	measure.Measurement
	Counted bool
	Samples []measure.Sample
	Receipt chat.ProvenReceipt `json:",omitzero"`
}
