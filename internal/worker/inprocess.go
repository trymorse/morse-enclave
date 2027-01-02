package worker

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"morse/backend/internal/health"
	"sync"
	"sync/atomic"
	"time"

	"morse/backend/internal/aimark"
	"morse/backend/internal/apierr"
	"morse/backend/internal/attested"
	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
	"morse/backend/internal/jobs"
	"morse/backend/internal/lookup"
	"morse/backend/internal/media"
	"morse/backend/internal/morsetee"
	"morse/backend/internal/plugins"
	"morse/backend/internal/research"
	"morse/backend/internal/speech"
	"morse/backend/internal/web"
	"morse/backend/internal/worker/taskrun"
)

type InProcess struct {
	phalaPinsRequired   bool
	inEnclave           bool
	oneAttempt          bool
	cutRecord           func(CutEvent)
	chats               map[string]chatName
	retired             map[string]string
	nonChats            map[string]nonChat
	images              map[string]media.ImageGenerator
	videos              map[string]media.VideoGenerator
	clipSealing         map[string]ClipSealing
	searches            map[string]web.Searcher
	sealedSearches      map[string]bool
	fetches             map[string]web.Fetcher
	researchers         map[string]research.Researcher
	transcribers        map[string]transcriber
	speakers            map[string]speech.Speaker
	endpoints           map[string]catalog.EndpointID
	lookup              *lookup.Relay
	plugins             *plugins.Relay
	reports             Reporter
	unpinned            func() []attested.UnpinnedRelease
	takeMorseHostEvents func(epoch string, ack uint64) morsetee.EventBatch
	vendorPins          func() *VendorPinsLag
	vendorPinsMode      string
	routesData          func() *RoutesData
	routesDigest        string
	now                 func() time.Time
	keepaliveEvery      time.Duration
	videoSubmit         time.Duration
	proofBudget         time.Duration
	retryAloneWait      time.Duration
	counters            counters
	earlier             earlierCalls
	sealing             sealedState
	nonces              sealedNonces
	pinLists            pinLists
	privacyVeil         *PrivacyVeil
	promptCheck         *PromptCheck
	clipPlaces          *clipPlaces
	marks               *aimark.Signer
	screened            map[string]Screened
	instance            string
	clips               *SealedClips
	mu                  sync.Mutex
	last                uint64
	opened              map[Handle]*entry
	tiers               map[string]catalog.Tier
	runs                map[Handle]*taskRun
	taskLife            time.Duration
	chatDecodes         atomic.Uint64
	reopens             atomic.Uint64
}

type Reporter interface {
	UnknownReplyField(model, field string)
	Failed(route string, err error)
	LookupBusy(service string)
	VendorRefused(VendorRefusal)
	VendorUnanswered(model, endpoint string, outcome health.Outcome, sent bool)
	UpstreamErrorChunk(model, host string, code chat.ErrorCode, shape *chat.RefusedShape)
	MidstreamBreak(model, host string, reason health.MidstreamReason)
	VendorUsageMissing(model string)
	VideoRefused(model, reason string)
	LinkRefused(model string, at health.Link)
	Unmarked(model string)
}

type VendorRefusal struct {
	Model    string
	Host     string
	Status   int
	Code     string
	Sentence apierr.RefusalSentence
	KeyEnv   string
}

type KeyEnvReporter interface {
	VendorUnansweredKey(model, endpoint string, outcome health.Outcome, sent bool, keyEnv string)
}

func reportVendorUnanswered(r Reporter, model, endpoint string, outcome health.Outcome, sent bool, keyEnv string) {
	if keyEnv != "" {
		if kr, ok := r.(KeyEnvReporter); ok {
			kr.VendorUnansweredKey(model, endpoint, outcome, sent, keyEnv)
			return
		}
	}
	r.VendorUnanswered(model, endpoint, outcome, sent)
}

type NopReporter struct{}

func (NopReporter) UnknownReplyField(string, string)                                      {}
func (NopReporter) Failed(string, error)                                                  {}
func (NopReporter) LookupBusy(string)                                                     {}
func (NopReporter) VendorRefused(VendorRefusal)                                           {}
func (NopReporter) VendorUnanswered(string, string, health.Outcome, bool)                 {}
func (NopReporter) UpstreamErrorChunk(string, string, chat.ErrorCode, *chat.RefusedShape) {}
func (NopReporter) MidstreamBreak(string, string, health.MidstreamReason)                 {}
func (NopReporter) VendorUsageMissing(string)                                             {}
func (NopReporter) VideoRefused(string, string)                                           {}
func (NopReporter) LinkRefused(string, health.Link)                                       {}
func (NopReporter) Unmarked(string)                                                       {}

type Config struct {
	Models              map[string]Model
	Retired             map[string]string
	Lookup              *lookup.Relay
	Plugins             *plugins.Relay
	Reports             Reporter
	Now                 func() time.Time
	CountingSlots       int
	Sealing             Sealing
	Keepalive           time.Duration
	VideoSubmit         time.Duration
	ProofBudget         time.Duration
	RetryAloneWait      time.Duration
	Unpinned            func() []attested.UnpinnedRelease
	TakeMorseHostEvents func(epoch string, ack uint64) morsetee.EventBatch
	VendorPins          func() *VendorPinsLag
	VendorPinsMode      string
	RoutesData          func() *RoutesData
	RoutesDigest        string
	PrivacyVeil         *PrivacyVeil
	PromptCheck         *PromptCheck
	Clips               *SealedClips
	InEnclave           bool
	PhalaPinsRequired   bool
	OneAttempt          bool
	CutRecord           func(CutEvent)
}

// why: lets the commands' build checks read the rule each built worker holds, without sending it a chat.
func (w *InProcess) PhalaPinsRequired() bool { return w.phalaPinsRequired }

// why: a prod worker never runs a chat under the one-attempt validation control, so a grant that asks for it there is
// refused, and the relay learns from Served that the control is missing before it sends one; the standalone worker and
// the proxy's in-process one both set OneAttempt from their environment here.
func OneAttemptIn(environment string) bool { return environment != "prod" }

func (w *InProcess) OneAttempt() bool { return w.oneAttempt }

func (w *InProcess) ChatDecodes() uint64 { return w.chatDecodes.Load() }

func (w *InProcess) Reopens() uint64 { return w.reopens.Load() }

func NewInProcess(cfg Config) (*InProcess, error) {
	for name, m := range cfg.Models {
		if err := m.Validate(); err != nil {
			return nil, fmt.Errorf("worker: model %s %w", name, err)
		}
	}
	marks, err := aimark.NewSigner()
	if err != nil {
		return nil, fmt.Errorf("worker: the AI mark's key: %w", err)
	}
	w := &InProcess{
		marks: marks,
		chats: indexChats(cfg.Models), retired: cfg.Retired, nonChats: map[string]nonChat{}, images: map[string]media.ImageGenerator{}, videos: map[string]media.VideoGenerator{}, clipSealing: map[string]ClipSealing{},
		searches: map[string]web.Searcher{}, sealedSearches: map[string]bool{}, fetches: map[string]web.Fetcher{}, researchers: map[string]research.Researcher{}, transcribers: map[string]transcriber{},
		speakers:  map[string]speech.Speaker{},
		endpoints: map[string]catalog.EndpointID{},
		lookup:    cfg.Lookup, plugins: cfg.Plugins, reports: cfg.Reports, unpinned: cfg.Unpinned, takeMorseHostEvents: cfg.TakeMorseHostEvents, vendorPins: cfg.VendorPins, vendorPinsMode: cfg.VendorPinsMode, routesData: cfg.RoutesData, routesDigest: cfg.RoutesDigest, privacyVeil: cfg.PrivacyVeil, promptCheck: cfg.PromptCheck, clipPlaces: newClipPlaces(), screened: map[string]Screened{}, instance: rand.Text(), clips: cfg.Clips, inEnclave: cfg.InEnclave, phalaPinsRequired: cfg.PhalaPinsRequired, oneAttempt: cfg.OneAttempt, cutRecord: cfg.CutRecord,
		now: cfg.Now, keepaliveEvery: cmp.Or(cfg.Keepalive, keepalive), videoSubmit: cmp.Or(cfg.VideoSubmit, videoSubmitTimeout), proofBudget: cmp.Or(cfg.ProofBudget, proofBudget), retryAloneWait: cmp.Or(cfg.RetryAloneWait, aloneRetryWait), opened: map[Handle]*entry{},
		tiers: map[string]catalog.Tier{}, runs: map[Handle]*taskRun{}, taskLife: taskrun.RunLife,
	}
	if w.now == nil {
		w.now = time.Now
	}
	w.sealing.Sealing, w.sealing.started = cfg.Sealing, w.now()
	if w.reports == nil {
		w.reports = NopReporter{}
	}
	if w.clips != nil && w.clips.Tickets == nil {
		return nil, errNoClipTickets
	}
	named := make([]catalog.Named, 0, len(cfg.Models))
	for name, m := range cfg.Models {
		w.tiers[name] = m.Tier
		w.indexNonChat(name, m)
		named = append(named, catalog.Named{Name: name, Model: m.ID, Tier: m.Tier, Order: m.Order})
	}
	idNames := catalog.IDNames(named)
	for id, name := range idNames {
		w.indexNonChat(id, cfg.Models[name])
	}
	for name, to := range cfg.Retired {
		live := cmp.Or(idNames[to], to)
		// why: a model id's own chat entry serves every tier the id does; idNames[to] is only its top tier's alias,
		// which may take sealed requests alone.
		if c, ok := w.chats[to]; ok {
			w.chats[name] = c
		}
		if tier, ok := w.tiers[live]; ok {
			w.tiers[name] = tier
		}
		if m, ok := cfg.Models[live]; ok {
			w.indexNonChat(name, m)
		}
	}
	w.counters.init(cfg.CountingSlots)
	return w, nil
}

func (w *InProcess) indexNonChat(name string, m Model) {
	for _, vendor := range append([]Model{m}, m.at(catalog.PlaceFallback)...) {
		if _, chats := vendor.Serves.(Chat); chats {
			continue
		}
		w.endpoints[name] = vendor.Endpoint
		w.nonChats[name] = nonChat{model: m.ID, tier: m.Tier}
		switch s := vendor.Serves.(type) {
		case Images:
			w.images[name] = s.ImageGenerator
			w.screened[name] = s.Screened
		case Videos:
			w.videos[name] = s.VideoGenerator
			w.screened[name] = s.Screened
			w.clipSealing[name] = s.Sealing
		case Search:
			w.searches[name] = s.Searcher
			w.sealedSearches[name] = s.SealedOnly
		case Fetch:
			w.fetches[name] = s.Fetcher
		case Research:
			w.researchers[name] = s.Researcher
		case Transcription:
			w.transcribers[name] = transcriber{Transcription: s, attester: vendor.Attester}
		case Speech:
			w.speakers[name] = s.Speaker
		}
	}
}

const videoSubmitTimeout = 2 * time.Minute

const proofBudget = 6 * time.Second

func (w *InProcess) Unpinned(context.Context) (Unpinned, error) {
	u := Unpinned{VendorPinsMode: w.vendorPinsMode}
	if w.unpinned != nil {
		u.Releases = w.unpinned()
	}
	if w.vendorPins != nil {
		u.VendorPins = w.vendorPins()
	}
	if w.routesData != nil {
		u.RoutesData = w.routesData()
	}
	if totals := w.promptChecks(); len(totals) > 0 {
		u.PromptChecks = &PromptChecks{Worker: w.instance, Totals: totals}
	}
	return u, nil
}

func (w *InProcess) TakeMorseHostEvents(_ context.Context, req MorseHostEventsRequest) (morsetee.EventBatch, error) {
	if w.takeMorseHostEvents == nil {
		return morsetee.EventBatch{}, nil
	}
	return w.takeMorseHostEvents(req.Epoch, req.Ack), nil
}

func (w *InProcess) Poll(ctx context.Context, route, vendorID string) (jobs.Poll, error) {
	if videos, known := w.videos[route]; known {
		p, err := videos.PollVideo(ctx, vendorID)
		return w.pollEgress(route).projectPoll(w.reports, route, p, err)
	}
	if vendor, known := w.researchers[route]; known {
		return vendor.Check(ctx, vendorID)
	}
	return jobs.Poll{}, errNoSuchRoute
}

func (w *InProcess) SealClip(ctx context.Context, route, ticketStr string) error {
	videos, known := w.videos[route]
	if !known {
		return errNoSuchRoute
	}
	if w.clips == nil || w.clipSealing[route] != ClipEnclavePull {
		return errClipStoreRefused
	}
	t, err := w.clips.openSealTicket(ticketStr)
	if err != nil {
		return err
	}
	rc, size, err := videos.OpenVideo(ctx, media.Output{VendorID: t.VendorID})
	w.reportLinkRefused(route, err)
	if errors.Is(err, media.ErrVideoGone) {
		return ErrVideoExpired
	}
	if err != nil {
		return err
	}
	defer rc.Close()
	return w.clips.storeTicket(ctx, t.Upload, rc, size)
}

func (w *InProcess) Discard(ctx context.Context, route, vendorID string) error {
	if d, ok := w.videos[route].(media.VideoDiscarder); ok {
		return d.DiscardVideo(ctx, vendorID)
	}
	return nil
}
