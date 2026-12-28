package worker

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"sync/atomic"
	"time"

	"morse/backend/internal/affinity"
	"morse/backend/internal/apierr"
	"morse/backend/internal/audio"
	"morse/backend/internal/billing/measure"
	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
	"morse/backend/internal/clip"
	"morse/backend/internal/dialect"
	"morse/backend/internal/e2ee"
	"morse/backend/internal/health"
	"morse/backend/internal/lookup"
	"morse/backend/internal/morsereceipt"
	"morse/backend/internal/nitro/verify"
	"morse/backend/internal/photos"
	"morse/backend/internal/plugins"
	"morse/backend/internal/research"
	"morse/backend/internal/seal"
	"morse/backend/internal/speech"
	"morse/backend/internal/taskseal"
	"morse/backend/internal/web"
	"morse/backend/internal/worker/taskrun"
)

var sealedMethods = []string{http.MethodGet, http.MethodPost, http.MethodDelete}

var SealedBodyCaps = map[string]int{
	SearchPattern: web.MaxRequestBody, FetchPattern: web.MaxRequestBody, ResearchPattern: research.MaxRequestBody, TranscriptionPattern: audio.MaxRequestBody, SpeechPattern: speech.MaxRequestBody,
	PluginCallPattern: plugins.MaxCallBody, PluginTokenPattern: plugins.MaxTokenBody, PluginRevokePattern: plugins.MaxTokenBody,
}

var (
	ErrSealedKeyUnknown  = apierr.Invalid(http.StatusMisdirectedRequest, "sealed_key_unknown", "No entry is sealed to this instance's key. Seal the request to every key in instances and send it once more.")
	ErrRelayTooOld       = apierr.Invalid(http.StatusServiceUnavailable, "relay_out_of_date", "This call is paid in credits only and the relay in front of the worker is from before that ask. Try again once the relay is updated.")
	ErrSealedNotYours    = apierr.Invalid(http.StatusMisdirectedRequest, "sealed_not_yours", "The relay does not serve this sealed route. The body is not marked as used, so another relay can still send it.")
	ErrSealedInvalid     = apierr.Invalid(http.StatusBadRequest, "sealed_invalid", "The sealed request does not open, or its inner request is not one the proxy serves sealed.")
	errSealedStale       = apierr.Invalid(http.StatusBadRequest, "sealed_stale", "The sealed request's ts is more than 120 seconds from the proxy's clock, which proxy_time gives, or before the proxy started.")
	errSealedReplay      = apierr.Invalid(http.StatusBadRequest, "sealed_replay", "This sealed request was opened before.")
	errPhotosGone        = apierr.Invalid(http.StatusConflict, "photos_gone", "A photo this message names is no longer held, or does not open. Send the message again with its photos inside.")
	errSealedUnavailable = apierr.Error{Status: http.StatusServiceUnavailable, Type: "server_error", Code: "sealed_unavailable", Message: "This proxy holds no sealing key."}
)

type Sealing struct {
	Keys
	Attest        func(ctx context.Context, nonce []byte) ([]byte, error)
	CacheSecret   func() [32]byte
	ReceiptSigner *morsereceipt.Signer
}

type Keys struct {
	identity *seal.Identity
	tasks    *taskseal.Holder
}

var errKeysPartial = errors.New("worker: a worker holds both its sealing identity and its task key, or neither")

func HoldKeys(identity *seal.Identity, tasks *taskseal.Holder) (Keys, error) {
	if identity == nil || tasks == nil {
		return Keys{}, errKeysPartial
	}
	return Keys{identity: identity, tasks: tasks}, nil
}

func (k Keys) Identity() *seal.Identity { return k.identity }

// Tasks is the task key the worker settled on, and nil while it is pending.
func (k Keys) Tasks() *taskseal.Key {
	if k.tasks == nil {
		return nil
	}
	key, _ := k.tasks.Key()
	return key
}

func (s Sealing) cacheKey() affinity.WorkerKey {
	if s.CacheSecret == nil {
		return affinity.WorkerKey{}
	}
	return affinity.NewWorkerKey(s.CacheSecret())
}

func (k Keys) taskKey() (*taskseal.Key, error) {
	if k.tasks == nil {
		return nil, errSealedUnavailable
	}
	key, settled := k.tasks.Key()
	if !settled {
		return nil, taskrun.ErrKeyPending
	}
	return key, nil
}

type SealedOpening struct {
	Body []byte
	Cast chat.Cast
	Framing
	KeyCaller        bool
	KeyFloor         catalog.Tier
	PrivacyVeil      VeilOpening
	KeySettings      bool
	CallerHost       string
	Country          string
	PhalaE2EEV21     bool
	ModelFallbacks   bool
	UltraPodSettings bool
	Ultra1214Cutover bool
	Replacements     map[string]string
	Reopenable       bool
	Photos           []photos.Copy
	// why: nil is a relay that serves every sealed route, as one that sends no list does; an empty list serves none.
	Serves []string
}

type SealedAdmission struct {
	Pattern string
	Admission
}

type SealedRefusal struct {
	Reply        []byte
	ReopenHandle Handle
}

func (SealedRefusal) Error() string { return "worker: refused a sealed request" }

// Attested is the worker's attestation. TaskEpoch names the task key it settled on, and is nil while the worker waits
// to take its key from a peer enclave.
type Attested struct {
	Document       []byte
	KeyID          seal.KeyID
	TaskEpoch      *taskseal.Epoch
	XWingPublicKey []byte
	ReceiptKey     *morsereceipt.KeyAttestation
}

type KeyUnknown struct{ Holds seal.KeyID }

func (KeyUnknown) Error() string { return ErrSealedKeyUnknown.Error() }

func (KeyUnknown) Unwrap() error { return ErrSealedKeyUnknown }

type sealedState struct {
	Sealing
	started time.Time
	replays seal.Replays
	floors  taskrun.Floors
	pcr0    atomic.Pointer[string]
}

func (s *sealedState) cachedPCR0() string {
	if p := s.pcr0.Load(); p != nil {
		return *p
	}
	return ""
}

func (w *InProcess) Attestation(ctx context.Context) (Attested, error) {
	if w.sealing.identity == nil {
		return Attested{}, errSealedUnavailable
	}
	document, err := w.sealing.Attest(ctx, nil)
	if err != nil {
		return Attested{}, err
	}
	if pcr0, err := verify.PCR0Unverified(document); err == nil && pcr0 != "" {
		w.sealing.pcr0.Store(&pcr0)
	}
	a := Attested{Document: document, KeyID: w.sealing.identity.KeyID(), TaskEpoch: &taskseal.Epoch{}, XWingPublicKey: w.sealing.identity.XWingPublicKey()}
	if w.sealing.ReceiptSigner != nil {
		receiptDoc, err := w.sealing.Attest(ctx, w.sealing.ReceiptSigner.Nonce())
		if err != nil {
			w.reports.Failed("morse-receipt-attestation", err)
		} else {
			if pcr0, err := verify.PCR0Unverified(receiptDoc); err == nil && pcr0 != "" {
				w.sealing.pcr0.Store(&pcr0)
			}
			ka := w.sealing.ReceiptSigner.KeyAttestation(receiptDoc)
			a.ReceiptKey = &ka
		}
	}
	if w.sealing.tasks != nil {
		a.TaskEpoch = nil
		if epoch, settled := w.sealing.tasks.State(); settled {
			a.TaskEpoch = &epoch
		}
	}
	return a, nil
}

func (w *InProcess) admitOnce(req seal.Request, isServed bool) error {
	at, err := w.sealing.replays.Admit(req.Enc, w.now(), func(at time.Time) error {
		switch {
		case !req.Fresh(at, w.sealing.started):
			return errSealedStale
		// why: refused here, the enc stays unmarked, so the relay can pass the untouched body to one that serves the route.
		case !isServed:
			return ErrSealedNotYours
		}
		return nil
	})
	switch {
	case errors.Is(err, errSealedStale):
		return SealedRefusal{Reply: sealedReplyOf(req.CEK, errSealedStale.Status, errSealedStale.EnvelopeWith("proxy_time", at.Unix()))}
	case errors.Is(err, seal.ErrReplayed):
		return SealedRefusal{Reply: sealedReplyOf(req.CEK, errSealedReplay.Status, errSealedReplay.Envelope())}
	}
	return err
}

func (w *InProcess) OpenSealed(ctx context.Context, o SealedOpening) (SealedAdmission, error) {
	if w.sealing.identity == nil {
		return SealedAdmission{}, errSealedUnavailable
	}
	req, err := w.sealing.identity.Open(o.Body)
	switch {
	case errors.Is(err, seal.ErrKeyUnknown):
		return SealedAdmission{}, KeyUnknown{Holds: w.sealing.identity.KeyID()}
	case err != nil:
		return SealedAdmission{}, ErrSealedInvalid
	}
	refuse := func(reply []byte, status int) (SealedAdmission, error) {
		return SealedAdmission{}, SealedRefusal{Reply: sealedReplyOf(req.CEK, status, reply)}
	}
	pattern, target, ok := sealedRoute(req.Method, req.Path)
	if err := w.admitOnce(req, !ok || o.Serves == nil || slices.Contains(o.Serves, pattern)); err != nil {
		return SealedAdmission{}, err
	}
	if !ok {
		return refuse(ErrSealedInvalid.Envelope(), ErrSealedInvalid.Status)
	}
	if req.Seen != nil {
		repeatsA21Header := slices.ContainsFunc(e2ee.RequestHeaders21[:], func(h string) bool { return len(req.Seen.Values(h)) > 1 })
		if target.Path == "/v1/chat/completions" && slices.Contains(req.Seen.Values(e2ee.HeaderVersion), e2ee.Version21) && repeatsA21Header {
			refusal := protocolRefusal(e2ee.ErrInvalidHeader)
			return refuse(refusal.Envelope(), refusal.Status)
		}
		return refuse(ErrSealedInvalid.Envelope(), ErrSealedInvalid.Status)
	}
	if req.Photos {
		if err := rebuildPhotos(&req, pattern, o.Photos); err != nil {
			return refuse(err.Envelope(), err.Status)
		}
	}
	if limit, capped := SealedBodyCaps[pattern]; capped && len(req.Body) > limit {
		return refuse(apierr.ErrRequestTooLarge.Envelope(), apierr.ErrRequestTooLarge.Status)
	}
	header := http.Header{}
	for name, value := range req.Headers {
		header.Add(name, value)
	}
	cek := req.CEK
	encSum := sha256.Sum256(req.Enc[:])
	receiptNonce := hex.EncodeToString(encSum[:])
	contentHdr := ContentHeaders(header)
	clipKey := header.Get(clip.KeyHeader)
	var reopen *sealedReopen
	if o.Reopenable {
		reopen = &sealedReopen{
			pattern: pattern, method: req.Method, path: target.Path, query: target.RawQuery,
			header: contentHdr, body: req.Body, cek: cek, veilHead: req.PrivacyVeil,
			creditsOnly: req.CreditsOnly, veilPartition: req.PrivacyVeilPartition, clipKey: clipKey, receiptNonce: receiptNonce,
		}
	}
	admitted, err := w.Open(ctx, Opening{Method: req.Method, Path: target.Path, Query: target.RawQuery, Header: contentHdr, Body: bytes.NewReader(req.Body), rawBody: req.Body, reopen: reopen, Cast: o.Cast, Framing: o.Framing, KeyCaller: o.KeyCaller, KeyFloor: o.KeyFloor, KeySettings: o.KeySettings,
		CallerHost: o.CallerHost, Country: o.Country, PrivacyVeil: o.PrivacyVeil, PhalaE2EEV21: o.PhalaE2EEV21, ModelFallbacks: o.ModelFallbacks, UltraPodSettings: o.UltraPodSettings, Ultra1214Cutover: o.Ultra1214Cutover, Replacements: o.Replacements, cek: &cek, veilHead: req.PrivacyVeil, creditsOnly: req.CreditsOnly, veilPartition: req.PrivacyVeilPartition, clipKey: clipKey, receiptNonce: receiptNonce})
	if err != nil {
		refusal := refusalWire(contentRefusal(err))
		var reopenHandle Handle
		if reopen != nil {
			reopenHandle = w.keepReopen(reopen)
		}
		return SealedAdmission{}, SealedRefusal{Reply: sealedReplyOf(req.CEK, refusal.Status, refusal.Envelope()), ReopenHandle: reopenHandle}
	}
	return SealedAdmission{Pattern: pattern, Admission: admitted}, nil
}

func rebuildPhotos(req *seal.Request, pattern string, copies []photos.Copy) *apierr.Error {
	if pattern != ChatPattern {
		return &ErrSealedInvalid
	}
	body, err := photos.Rebuild(req.Body, copies, seal.MaxBody)
	// why: over-budget expansion within seal.MaxBody maps to photos_gone so clients retry with photos inline.
	switch {
	case errors.Is(err, photos.ErrTooBig):
		return &apierr.ErrRequestTooLarge
	case err != nil:
		return &errPhotosGone
	}
	req.Body = body
	return nil
}

func (w *InProcess) ReopenSealed(ctx context.Context, h Handle, o SealedOpening) (SealedAdmission, error) {
	saved, ok := w.popReopen(h)
	if !ok {
		return SealedAdmission{}, apierr.ErrUnavailable
	}
	w.reopens.Add(1)
	var cek *[32]byte
	if saved.direct == nil {
		k := saved.cek
		cek = &k
	}
	admitted, err := w.Open(ctx, Opening{Method: saved.method, Path: saved.path, Query: saved.query, Header: saved.header, Body: bytes.NewReader(saved.body), rawBody: saved.body, cachedChat: saved.chat, direct: saved.direct, Cast: o.Cast, Framing: o.Framing, KeyCaller: o.KeyCaller, KeyFloor: o.KeyFloor, KeySettings: o.KeySettings,
		CallerHost: o.CallerHost, Country: o.Country, PrivacyVeil: o.PrivacyVeil, PhalaE2EEV21: o.PhalaE2EEV21, ModelFallbacks: o.ModelFallbacks, UltraPodSettings: o.UltraPodSettings, Ultra1214Cutover: o.Ultra1214Cutover, Replacements: o.Replacements, cek: cek, veilHead: saved.veilHead, creditsOnly: saved.creditsOnly, veilPartition: saved.veilPartition, clipKey: saved.clipKey, receiptNonce: saved.receiptNonce})
	if err != nil {
		refusal := refusalWire(contentRefusal(err))
		if saved.direct != nil {
			return SealedAdmission{}, DoorRefusal{Status: refusal.Status, Body: refusal.Envelope()}
		}
		return SealedAdmission{}, SealedRefusal{Reply: sealedReplyOf(*cek, refusal.Status, refusal.Envelope())}
	}
	return SealedAdmission{Pattern: saved.pattern, Admission: admitted}, nil
}

type chatAffinity struct {
	digest    affinity.Digest
	byOpening bool
	optedOut  bool
}

type cachedChat struct {
	req   *chat.Request
	reply func() dialect.Encoder
	aff   chatAffinity
}

func (w *InProcess) decodeChat(o Opening, p protocol, d dialect.Dialect) (cachedChat, []byte, error) {
	sent := o.rawBody
	if sent == nil && o.Body != nil {
		read, err := io.ReadAll(o.Body)
		if err != nil {
			return cachedChat{}, nil, contentRefusal(err)
		}
		sent = read
	}
	if o.cachedChat != nil {
		return *o.cachedChat, sent, nil
	}
	rawBody := sent
	reply := func() dialect.Encoder { return dialect.ChatCompletions{} }
	if !d.Native() {
		decoded, err := w.decode(sent, p, d)
		if err != nil {
			return cachedChat{}, nil, err
		}
		rawBody, reply = decoded.Body, decoded.Reply
	}
	w.chatDecodes.Add(1)
	req, err := requestOf(rawBody, p)
	if err != nil {
		return cachedChat{}, nil, err
	}
	digest, byOpening := affinity.DigestOf(req)
	cached := cachedChat{
		req:   req,
		reply: reply,
		aff:   chatAffinity{digest: digest, byOpening: byOpening, optedOut: affinity.OptedOut(req)},
	}
	if o.reopen != nil {
		c := cached
		o.reopen.chat = &c
	}
	return cached, sent, nil
}

func tidyPath(p string) bool {
	clean := path.Clean(p)
	return p == clean || (clean != "/" && p == clean+"/")
}

func sealedRoute(method, target string) (string, *url.URL, bool) {
	u, err := url.ParseRequestURI(target)
	if err != nil || u.Host != "" || !tidyPath(u.Path) || !slices.Contains(sealedMethods, method) {
		return "", nil, false
	}
	_, pattern := mux.Handler(&http.Request{Method: method, URL: u})
	return pattern, u, pattern != ""
}

func sealedReplyOf(cek [32]byte, status int, body []byte) []byte {
	var out bytes.Buffer
	stream, _ := seal.NewStream(&out, func() {}, cek)
	stream.Begin(seal.ReplyHead{Status: status, Headers: http.Header{"Content-Type": {"application/json"}}})
	stream.Write(body)
	stream.Close()
	return out.Bytes()
}

type sealedReply struct {
	outer  http.ResponseWriter
	stream *seal.Stream
	inner  http.Header
	status int
	code   string
	left   atomic.Bool
}

func newSealedReply(outer http.ResponseWriter, cek [32]byte) *sealedReply {
	h := outer.Header()
	h.Set("Content-Type", seal.ContentType)
	h.Set("Cache-Control", "no-store")
	rc := http.NewResponseController(outer)
	stream, _ := seal.NewStream(outer, func() { rc.Flush() }, cek)
	return &sealedReply{outer: outer, stream: stream, inner: http.Header{}}
}

func (s *sealedReply) leave() { s.left.Store(true) }

func (s *sealedReply) Header() http.Header { return s.inner }

func (s *sealedReply) WriteHeader(code int) {
	if s.status != 0 || code < http.StatusOK {
		return
	}
	s.status = code
	s.stream.Begin(seal.ReplyHead{Status: code, Headers: s.inner.Clone()})
}

func (s *sealedReply) Write(p []byte) (int, error) {
	s.WriteHeader(http.StatusOK)
	if s.status >= http.StatusInternalServerError && s.code == "" {
		s.code = sealedFailureCode(p)
	}
	if s.left.Load() {
		return 0, errClientLeft
	}
	return s.stream.Write(p)
}

func (s *sealedReply) NoteRefusal(refusal apierr.Error) {
	if s.status == 0 && refusal.Status >= http.StatusInternalServerError {
		s.code = listedFailureCode(refusal.Code)
	}
}

func (s *sealedReply) FlushError() error { return s.stream.Err() }

func (s *sealedReply) Unwrap() http.ResponseWriter { return s.outer }

func (s *sealedReply) close() (int, error) {
	s.WriteHeader(http.StatusOK)
	err := s.stream.Close()
	return s.status, err
}

func (s *sealedReply) finish(m *Measured) {
	status, err := s.close()
	// why: the seal batches its frames, so a 429 the worker wrote reaches the caller only once the stream closes.
	m.Answered = m.Answered && err == nil
	m.SealedStatusClass = status / 100
	if status >= http.StatusInternalServerError {
		m.SealedStatus, m.SealedCode = status, cmp.Or(s.code, sealedCodeOther)
	}
	m.Refusal = measure.NoRefusal
	if m.Health.Outcome == health.ContentFilter {
		m.Health.Outcome = health.ClientError
	}
	if m.ResultRefused == health.RefusedContentRejected {
		m.ResultRefused = ""
	}
}

const sealedCodeOther = "other"

// why: a relay that keeps the vendor's envelope can put the vendor's own error code in the inner body, and a vendor's
// code may say anything about the sealed request, so only codes the worker writes itself reach the relay.
var sealedFailureCodes = []string{
	apierr.ErrUpstream.Code, apierr.ErrUpstreamBusy.Code, apierr.ErrUpstreamUnavailable.Code, apierr.ErrUpstreamRefused.Code,
	apierr.ErrUnattested.Code, apierr.ErrUpstreamRetention.Code, apierr.ErrUnavailable.Code, apierr.ErrPromptCheckDown.Code,
	lookup.ErrUnavailable.Code, lookup.ErrBusy.Code, ErrVeilUnavailable.Code,
}

func sealedFailureCode(body []byte) string {
	var envelope struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &envelope) != nil {
		return sealedCodeOther
	}
	return listedFailureCode(envelope.Error.Code)
}

func listedFailureCode(code string) string {
	if !slices.Contains(sealedFailureCodes, code) {
		return sealedCodeOther
	}
	return code
}

// why: the Phala and NEAR schemes send a sealed message's text as hex, while parts of its tools can travel in the clear.
func (r chatRoute) sealedHexBytes(req *chat.Request) int {
	if r.speaks == nil {
		return 0
	}
	if n := req.SealedHex(); n > 0 {
		return n
	}
	msgs, err := req.Messages()
	if err != nil {
		return 0
	}
	n := 0
	for _, m := range msgs {
		n += m.TextBytes()
	}
	return n
}
