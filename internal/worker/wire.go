package worker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/billing/measure"
	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
	"morse/backend/internal/enum"
	"morse/backend/internal/photos"
	"morse/backend/internal/seal"
	"morse/backend/internal/taskseal"
	"morse/backend/internal/worker/taskrun"
)

const (
	headerMethod        = "Worker-Method"
	headerPath          = "Worker-Path"
	headerQuery         = "Worker-Query"
	headerOpening       = "Worker-Opening"
	headerHandle        = "Worker-Handle"
	headerVendorID      = "Worker-Vendor-Id"
	headerSealTicket    = "Worker-Seal-Ticket"
	headerMeasured      = "Worker-Measured"
	headerDeferred      = "Worker-Deferred"
	headerContentLength = "Worker-Content-Length"
	headerRefusalCode   = "Worker-Refusal-Code"
	headerVendorStatus  = "Worker-Vendor-Status"
	headerKeyID         = "Worker-Key-Id"
	headerXWingKey      = "Worker-XWing-Key"
	headerReceiptKey    = "Worker-Receipt-Key"
	headerReceiptDoc    = "Worker-Receipt-Document"
	headerTaskEpoch     = "Worker-Task-Epoch"
	headerTaskKey       = "Worker-Task-Key"
	taskKeyPending      = "pending"
)

func (h Handle) MarshalJSON() ([]byte, error) { return json.Marshal(h.id) }

func (h *Handle) UnmarshalJSON(data []byte) error { return json.Unmarshal(data, &h.id) }

type admissionKind uint8

const (
	admitsChat admissionKind = iota
	admitsMedia
	admitsCall
	admitsRead
	admitsLookup
	admitsPlugin
	admitsTask
	admitsTokenCount
)

var admissionKindNames = enum.Names[admissionKind]{
	admitsChat: "chat", admitsMedia: "media", admitsCall: "call", admitsRead: "read", admitsLookup: "lookup", admitsPlugin: "plugin", admitsTask: "task",
	admitsTokenCount: "token_count",
}

func (k admissionKind) MarshalText() ([]byte, error) { return admissionKindNames.MarshalText(k) }

func (k *admissionKind) UnmarshalText(text []byte) error {
	return admissionKindNames.UnmarshalText(k, text)
}

type grantKind uint8

const (
	grantsChat grantKind = iota
	grantsMedia
	grantsCall
	grantsVideoRead
	grantsResearchRead
	grantsResearchEvents
	grantsLookup
	grantsPlugin
	grantsTokenCount
)

var grantKindNames = enum.Names[grantKind]{
	grantsChat: "chat", grantsMedia: "media", grantsCall: "call",
	grantsVideoRead: "video_read", grantsResearchRead: "research_read", grantsResearchEvents: "research_events", grantsLookup: "lookup",
	grantsPlugin: "plugin", grantsTokenCount: "token_count",
}

func (k grantKind) MarshalText() ([]byte, error) { return grantKindNames.MarshalText(k) }

func (k *grantKind) UnmarshalText(text []byte) error { return grantKindNames.UnmarshalText(k, text) }

type envelope[K any] struct {
	Kind    K               `json:"kind"`
	Handle  Handle          `json:"handle"`
	Fields  json.RawMessage `json:"fields"`
	Pattern string          `json:"pattern,omitempty"`
}

func enveloped[K any](k K, h Handle, v any, pattern string) (envelope[K], error) {
	fields, err := json.Marshal(v)
	return envelope[K]{Kind: k, Handle: h, Fields: fields, Pattern: pattern}, err
}

func decodeAdmission[A Admission, P interface {
	*A
	take(Handle)
}](e envelope[admissionKind]) (Admission, error) {
	var a A
	err := json.Unmarshal(e.Fields, &a)
	P(&a).take(e.Handle)
	return a, err
}

func decodeGrant[G Grant](e envelope[grantKind]) (Grant, error) {
	var g G
	err := json.Unmarshal(e.Fields, &g)
	return g, err
}

var admissionOfKind = map[admissionKind]func(envelope[admissionKind]) (Admission, error){
	admitsChat:       decodeAdmission[ChatAdmission, *ChatAdmission],
	admitsMedia:      decodeAdmission[MediaAdmission, *MediaAdmission],
	admitsCall:       decodeAdmission[CallAdmission, *CallAdmission],
	admitsRead:       decodeAdmission[ReadAdmission, *ReadAdmission],
	admitsLookup:     decodeAdmission[LookupAdmission, *LookupAdmission],
	admitsPlugin:     decodeAdmission[PluginAdmission, *PluginAdmission],
	admitsTask:       decodeAdmission[TaskAdmission, *TaskAdmission],
	admitsTokenCount: decodeAdmission[TokenCountAdmission, *TokenCountAdmission],
}

var grantOfKind = map[grantKind]func(envelope[grantKind]) (Grant, error){
	grantsChat:           decodeGrant[ChatGrant],
	grantsMedia:          decodeGrant[MediaGrant],
	grantsCall:           decodeGrant[CallGrant],
	grantsVideoRead:      decodeGrant[VideoReadGrant],
	grantsResearchRead:   decodeGrant[ResearchReadGrant],
	grantsResearchEvents: decodeGrant[ResearchEventsGrant],
	grantsLookup:         decodeGrant[LookupGrant],
	grantsPlugin:         decodeGrant[PluginGrant],
	grantsTokenCount:     decodeGrant[TokenCountGrant],
}

func admissionWire(a Admission, pattern string) ([]byte, error) {
	e, err := enveloped(a.kind(), a.Handle(), a, pattern)
	if err != nil {
		return nil, err
	}
	return json.Marshal(e)
}

func admissionOf(data []byte) (SealedAdmission, error) {
	var e envelope[admissionKind]
	if err := json.Unmarshal(data, &e); err != nil {
		return SealedAdmission{}, err
	}
	a, err := admissionOfKind[e.Kind](e)
	return SealedAdmission{Pattern: e.Pattern, Admission: a}, err
}

func grantWire(h Handle, g Grant) (envelope[grantKind], error) { return enveloped(g.kind(), h, g, "") }

func grantOf(data []byte) (Handle, Grant, error) {
	var e envelope[grantKind]
	if err := json.Unmarshal(data, &e); err != nil {
		return Handle{}, nil, err
	}
	g, err := grantOfKind[e.Kind](e)
	return e.Handle, g, err
}

type handleRequest struct {
	Handle Handle `json:"handle"`
}

type taskAdoptRequest struct {
	Handle   Handle `json:"handle"`
	Revision int64  `json:"revision"`
}

type submitRequest struct {
	Handle Handle   `json:"handle"`
	Grant  JobGrant `json:"grant"`
}

type cutRequest struct {
	Handle Handle      `json:"handle"`
	Reason measure.Cut `json:"reason"`
}

type pollRequest struct {
	Route    string    `json:"route"`
	VendorID string    `json:"vendor_id"`
	Deadline time.Time `json:"deadline"`
}

type sealClipRequest struct {
	Route    string    `json:"route"`
	Ticket   string    `json:"ticket"`
	Deadline time.Time `json:"deadline"`
}

func (p pollRequest) context(ctx context.Context) (context.Context, context.CancelFunc) {
	return until(ctx, p.Deadline)
}

type characterRequest struct {
	Text     string    `json:"text"`
	Deadline time.Time `json:"deadline"`
}

func until(ctx context.Context, deadline time.Time) (context.Context, context.CancelFunc) {
	if deadline.IsZero() {
		return context.WithCancel(ctx)
	}
	return context.WithDeadline(ctx, deadline)
}

// why: WireVersion moves with every field a relay or a worker must act on; 7 is ChatAdmission.CreditsOnly, which an older relay would drop and then fund from the included use. The worker refuses a credits-only opening whose relay does not state it. 8 is ChatAdmission.LastResort, which an older relay would grant in any order, sending a chat without its setting while a host that takes it was free. 9 is ChatAdmission.PodExcludedBy, which an older relay would drop and then fund a pod-excluding Ultra call from Ultra's included pool. 10 is the StoreBuild of the media, job and video read grants, which an older worker would drop and then show a store app pictures nobody read. 11 is ChatAdmission.Enveloped, which an older relay would drop and then cap a NEAR version 4 bill at its claimed hold. 12 is the opening's Serves, which an older worker would drop and then mark a sealed body used that the relay must pass on whole. 13 is the RefSlots of MediaGrant and JobGrant, which an older worker would drop and then refuse SpicyAPI reference uploads. 14 is Worker-Seal-Ticket and /seal-clip, which an older relay or worker would drop instead of sealing completed SpicyAPI clips in the enclave.
const WireVersion = 14

const headerWire = "X-Worker-Wire"

type Served struct {
	Digest      string `json:"digest"`
	Wire        int    `json:"wire"`
	SealedClips bool   `json:"sealed_clips,omitempty"`
	OneAttempt  bool   `json:"one_attempt,omitempty"`
}

type evidenceRequest struct {
	Vendor
	Nonce string `json:"nonce,omitempty"`
	V3    bool   `json:"v3,omitempty"`
	Code  bool   `json:"code,omitempty"`
	// why: no WireVersion bump: a worker from before this field serves the report on the shared key, which a client that
	// asked for servers' own keys refuses.
	PerServer bool   `json:"per_server,omitempty"`
	ID        string `json:"id,omitempty"`
}

func (r evidenceRequest) format() Format {
	switch {
	case r.PerServer:
		return FormatPerServer
	case r.V3 && r.Code:
		return FormatV3Code
	case r.V3:
		return FormatV3
	}
	return FormatReport
}

func attestRequest(v Vendor, nonce string, f Format) evidenceRequest {
	return evidenceRequest{Vendor: v, Nonce: nonce, V3: f == FormatV3 || f == FormatV3Code, Code: f == FormatV3Code, PerServer: f == FormatPerServer}
}

// A report crosses as bytes, not as JSON, so the client gets the gateway's exact bytes back.
type attestationWire struct {
	Report      []byte `json:"report"`
	BindModel   string `json:"bind_model"`
	GPUVerdicts []byte `json:"gpu_verdicts,omitempty"`
	// why: no WireVersion bump: a worker from before this field leaves it out, and a client then refuses the AMD host.
	AMDCollateral *chat.AMDCollateral `json:"amd_collateral,omitempty"`
	VendorPins    *chat.VendorPins    `json:"vendor_pins,omitempty"`
}

type sessionsWire struct {
	Sessions []chat.ListedSession `json:"sessions"`
}

var ErrCastUnknown = apierr.Invalid(http.StatusMisdirectedRequest, "cast_unknown", "This worker does not hold the named character cast.")

type castWire struct {
	Prompts []chat.PromptHash `json:"prompts,omitempty"`
	Rules   string            `json:"rules,omitempty"`
}

type castSynced struct {
	Digest string `json:"digest"`
}

type photoWire struct {
	ID   string `json:"id"`
	Size int    `json:"size"`
}

func photosOnWire(copies []photos.Copy) (named []photoWire, size int) {
	for _, c := range copies {
		named = append(named, photoWire{ID: c.ID.Encode(), Size: len(c.Sealed)})
		size += len(c.Sealed)
	}
	return named, size
}

func photosOffWire(body []byte, named []photoWire) (sealed []byte, copies []photos.Copy, ok bool) {
	at := len(body)
	copies = make([]photos.Copy, len(named))
	for n, p := range slices.Backward(named) {
		id, valid := photos.ParseID(p.ID)
		if !valid || p.Size <= 0 || p.Size > at {
			return nil, nil, false
		}
		copies[n] = photos.Copy{ID: id, Sealed: body[at-p.Size : at : at]}
		at -= p.Size
	}
	return body[:at:at], copies, true
}

type openingWire struct {
	CastDigest     string            `json:"cast_digest,omitempty"`
	Prompts        []chat.PromptHash `json:"prompts,omitempty"`
	Rules          string            `json:"rules,omitempty"`
	Launch         *chat.Launch      `json:"launch,omitempty"`
	Own            *chat.OwnFrame    `json:"own,omitempty"`
	Writing        *chat.Writing     `json:"writing,omitempty"`
	KeyCaller      bool              `json:"key_caller,omitempty"`
	KeyFloor       string            `json:"key_floor,omitempty"`
	KeySettings    bool              `json:"key_settings,omitempty"`
	CallerHost     string            `json:"caller_host,omitempty"`
	Country        string            `json:"country,omitempty"`
	Veil           VeilOpening       `json:"privacy_veil,omitzero"`
	PhalaE2EEV21   bool              `json:"phala_e2ee_v21,omitempty"`
	ModelFallbacks bool              `json:"model_fallbacks,omitempty"`
	// why: no WireVersion bump: a worker from before this field ships a routes.json that declares no pod settings, so
	// one that ignores it narrows the same.
	UltraPodSettings bool `json:"ultra_pod_settings,omitempty"`
	Ultra1214Cutover bool `json:"ultra_1214_cutover,omitempty"`
	// why: no WireVersion bump: a worker from before this field leaves a paused model in place, which the relay refuses.
	Replacements map[string]string `json:"replacements,omitempty"`
	Reopenable   bool              `json:"reopenable,omitempty"`
	Serves       []string          `json:"serves,omitzero"`
	// why: no WireVersion bump: a worker from before this field reads the copies as part of the sealed body, which then does not open, and it would refuse the head's photos flag anyway.
	Photos   []photoWire `json:"photos,omitempty"`
	keyFloor catalog.Tier
}

func encodeOpeningWire(header http.Header, c chat.Cast, o openingWire, keyFloor catalog.Tier) {
	if o.CastDigest == "" {
		o.Prompts, o.Rules = c.Prompts(), c.Rules()
	}
	if keyFloor.Valid() {
		o.KeyFloor = keyFloor.String()
	}
	raw, _ := json.Marshal(o)
	header.Set(headerOpening, base64.StdEncoding.EncodeToString(raw))
}

func openingOf(header http.Header) (openingWire, error) {
	var o openingWire
	raw, err := base64.StdEncoding.DecodeString(header.Get(headerOpening))
	if err != nil || json.Unmarshal(raw, &o) != nil || o.Launch != nil && o.Launch.ID == "" || o.Launch != nil && o.Own != nil ||
		o.Writing != nil && slices.ContainsFunc(o.Writing.Examples, func(e chat.Example) bool { return e.ID == "" }) {
		return openingWire{}, errors.New("worker: malformed " + headerOpening)
	}
	if o.KeyFloor != "" {
		if o.keyFloor, err = catalog.ParseTier(o.KeyFloor); err != nil {
			return openingWire{}, errors.New("worker: malformed " + headerOpening)
		}
	}
	return o, nil
}

func refusalWire(err error) apierr.Error {
	var refusal apierr.Error
	if errors.As(err, &refusal) {
		return refusal
	}
	return apierr.ErrInvalidBody
}

func wireRefusal(resp *http.Response) error {
	var e struct {
		Error struct {
			Message, Type, Code, Reason string
			Param                       *string
		} `json:"error"`
		KeyID *seal.KeyID     `json:"key_id"`
		Epoch *taskseal.Epoch `json:"epoch"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, apierr.MaxErrorBody)).Decode(&e); err != nil || e.Error.Type == "" {
		return fmt.Errorf("worker: status %d with no refusal envelope", resp.StatusCode)
	}
	if e.Error.Code == ErrSealedKeyUnknown.Code {
		if e.KeyID == nil {
			return errors.New("worker: sealed_key_unknown without the key the worker holds")
		}
		return KeyUnknown{Holds: *e.KeyID}
	}
	if e.Error.Code == taskrun.ErrEpochUnknown.Code {
		if e.Epoch == nil {
			return errors.New("worker: task_epoch_unknown without the epoch the worker holds")
		}
		return taskrun.EpochUnknown{Holds: *e.Epoch}
	}
	refusal := apierr.Error{Status: resp.StatusCode, Type: e.Error.Type, Code: e.Error.Code, Message: e.Error.Message, Reason: e.Error.Reason}
	if e.Error.Param != nil {
		refusal.Param = *e.Error.Param
	}
	return refusal
}
