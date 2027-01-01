package main

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"morse/backend/internal/basemap"
	"morse/backend/internal/baseurl"
	"morse/backend/internal/objectstore"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata"

	"morse/backend/cmd/internal/vendors"
	"morse/backend/internal/attestation"
	"morse/backend/internal/billing/money"
	"morse/backend/internal/door"
	"morse/backend/internal/keypool"
	"morse/backend/internal/lookup"
	"morse/backend/internal/morsereceipt"
	"morse/backend/internal/nitro"
	"morse/backend/internal/phala"
	"morse/backend/internal/pinsig"
	"morse/backend/internal/placephotos"
	"morse/backend/internal/plugins"
	"morse/backend/internal/podpins"
	"morse/backend/internal/privacyveil"
	"morse/backend/internal/productimage"
	"morse/backend/internal/routes"
	"morse/backend/internal/routesdata"
	"morse/backend/internal/seal"
	"morse/backend/internal/taskseal"
	"morse/backend/internal/tee"
	"morse/backend/internal/tinfoil"
	"morse/backend/internal/vendorpins"
	"morse/backend/internal/vsock"
	"morse/backend/internal/worker"
)

const (
	readHeaderTimeout = 10 * time.Second
	shutdownGrace     = 30 * time.Second
	exitServeFailed   = 1
	exitBadConfig     = 2
)

type built struct {
	server      *http.Server
	vsockServer *http.Server
	vsockPort   uint32
	inner       *worker.InProcess
	gates       *vendors.Gates
	pins        *vendorpins.Loader
	morsePins   *vendorpins.MorseHostsLoader
	pods        *podpins.Loader
	routes      int
	routesData  routesdata.Checker
	door        *listeningDoor
	// filter and veil are the Privacy Veil's, when this worker serves it: in an enclave, or in dev, with a filter key.
	filter  *tee.PrivacyFilter
	veil    *worker.PrivacyVeil
	checker *tee.PromptChecker
}

const (
	privacyFilterKeyEnv   = "TINFOIL_PRIVACY_FILTER_API_KEY"
	privacyFilterCallsEnv = "PROXY_PRIVACY_VEIL_FILTER_CALLS"
	// why: measured into the enclave image, so the host cannot stop the worker reading signed pod lists.
	podPinsEnv = "PROXY_POD_PINS"
	// why: measured into the enclave image, so the host cannot turn the check off or on at run time.
	phalaServerCheckEnv   = "PROXY_PHALA_SERVER_CHECK"
	privacyVeilCacheBytes = 64 << 20
	privacyVeilCacheTTL   = time.Hour
	privacyVeilLogEvery   = time.Minute
)

func build(getenv func(string) string, log *logger) (built, error) {
	return buildWithEnviron(getenv, nil, log)
}

func buildWithEnviron(getenv func(string) string, environ []string, log *logger) (built, error) {
	attester := nitro.Open()
	if _, enclave := attester.(nitro.NSM); !enclave && getenv("PROXY_ENVIRONMENT") == "prod" {
		return built{}, errors.New("PROXY_ENVIRONMENT=prod needs /dev/nsm: off an enclave the worker could attest only with a stand-in document")
	}
	return buildOnWithEnviron(attester, getenv, environ, log)
}

// why: split from build so a test can assemble a prod worker off an enclave on the stand-in attester; build alone
// holds the check that keeps a deployed prod worker on /dev/nsm.
func buildOn(attester nitro.Attester, getenv func(string) string, log *logger) (built, error) {
	return buildOnWithEnviron(attester, getenv, nil, log)
}

func buildOnWithEnviron(attester nitro.Attester, getenv func(string) string, environ []string, log *logger) (built, error) {
	addr := getenv("PROXY_WORKER_ADDR")
	if addr == "" {
		return built{}, errors.New("PROXY_WORKER_ADDR is required")
	}
	var vsockPort uint32
	if raw := getenv("PROXY_WORKER_VSOCK_PORT"); raw != "" {
		var err error
		if vsockPort, err = vsock.ParsePort(raw); err != nil {
			return built{}, fmt.Errorf("PROXY_WORKER_VSOCK_PORT: %w", err)
		}
	}
	path := getenv("PROXY_ROUTES_FILE")
	if path == "" {
		return built{}, errors.New("PROXY_ROUTES_FILE is required")
	}
	boot, err := os.ReadFile(path)
	if err != nil {
		return built{}, fmt.Errorf("PROXY_ROUTES_FILE: %w", err)
	}
	file, err := routes.ParseFile(boot, money.ListPrice)
	if err != nil {
		return built{}, fmt.Errorf("PROXY_ROUTES_FILE: %w", err)
	}
	rts, err := vendors.StandInRoutes(getenv, file.Routes)
	if err != nil {
		return built{}, err
	}
	bootSum := sha256.Sum256(boot)
	digest := hex.EncodeToString(bootSum[:])
	environment := getenv("PROXY_ENVIRONMENT")
	if environment != "dev" && environment != "prod" {
		return built{}, errors.New("PROXY_ENVIRONMENT must be dev or prod, the environment the web app checks in each attestation")
	}
	identity, taskKey, err := nitro.Key(attester, getenv("PROXY_HPKE_DEV_KEY"))
	if err != nil {
		return built{}, err
	}
	trust, err := door.Production()
	if err != nil {
		return built{}, err
	}
	floor, err := doorFloor(getenv("PROXY_DOOR_FLOOR"), environment)
	if err != nil {
		return built{}, err
	}
	self := nitro.Self{Attester: attester, Identity: identity, Environment: environment, PublishXWing: true}
	gate, err := door.New(environment, self, trust, floor)
	if err != nil {
		return built{}, err
	}
	tasks := taskKeys(attester, taskKey, time.Now())
	_, enclave := attester.(nitro.NSM)
	clips, receiver, err := sealedClipsOf(getenv, rts, enclave, tasks)
	if err != nil {
		return built{}, err
	}
	if receiver != nil {
		receiver.Observe = log.clipUpload
	}
	gate.ServeTaskKeys(tasks)
	mode, err := vendorpins.ParseMode(getenv("PROXY_VENDOR_PINS"))
	if err != nil {
		return built{}, fmt.Errorf("PROXY_VENDOR_PINS: %w", err)
	}
	podMode, err := podpins.ParseMode(getenv(podPinsEnv))
	if err != nil {
		return built{}, fmt.Errorf("%s: %w", podPinsEnv, err)
	}
	serverCheck, err := phala.ParseServerCheck(getenv(phalaServerCheckEnv))
	if err != nil {
		return built{}, fmt.Errorf("%s: %w", phalaServerCheckEnv, err)
	}
	routesMode, err := routesdata.ParseMode(getenv(routesDataEnv))
	if err != nil {
		return built{}, fmt.Errorf("%s: %w", routesDataEnv, err)
	}
	// The trusted time is the NSM attestation document's, which the host cannot move, as in the door's handoff.
	trustedTime := func(ctx context.Context) (time.Time, error) {
		document, err := gate.Attest(ctx, nil)
		if err != nil {
			return time.Time{}, err
		}
		return self.Time(document)
	}
	transport, client := vendors.NewClient()
	if err := standIns(getenv, environment, attester, transport); err != nil {
		return built{}, err
	}
	morseHosts, err := vendors.ReadMorseHosts(rts, environment, getenv)
	if err != nil {
		return built{}, err
	}
	gates := vendors.NewGates(transport, client, attestation.NVIDIAPolicy(), log.attestation).WithLists(log.tinfoilList).WithMorseHosts(morseHosts)
	gates.CheckPhalaServers(tee.PhalaServers{Mode: serverCheck, OnJudged: log.phalaServerJudged, OnUnserved: log.phalaServersUnserved})
	var checker *tee.PromptChecker
	pins := vendorpins.New(vendorpins.Config{
		Mode: mode, Client: client, Root: trust.Root, Identity: trust.Identity, Witnesses: trust.Witnesses, MaxAge: door.PinsMaxAge, Floor: floor,
		Now:     trustedTime,
		Observe: log.vendorPins,
		OnSwap: func() {
			gates.Wake()
			if checker != nil {
				checker.Wake()
			}
		},
	})
	morsePins := vendorpins.NewMorseHosts(vendorpins.Config{
		Mode: mode, Client: client, Root: trust.Root, Identity: trust.Identity, Witnesses: trust.Witnesses, MaxAge: door.PinsMaxAge, Floor: floor,
		Now: trustedTime, Observe: log.vendorPins, OnSwap: gates.Wake,
	})
	pods := podpins.New(podpins.Config{
		Mode: podMode, Environment: environment, Client: client, MaxAge: door.PinsMaxAge, Floor: floor, Slots: routes.PodSlots(rts),
		Signer: pinsig.Signer{Root: trust.Root, Identity: trust.Identity, Witnesses: trust.Witnesses},
		Now:    trustedTime, Observe: log.podPins,
	})
	unwrapped := func() { log.log(researchUnwrapped, fields{}) }
	keys, err := vendors.ReadKeys(rts, getenv)
	if err != nil {
		return built{}, err
	}
	var pools map[string]*keypool.Pool
	if environ != nil {
		pools, err = vendors.ReadPoolsEnviron(rts, environ, keypool.WithObserve(log.keyPoolEvent))
	} else {
		pools, err = vendors.ReadPools(rts, getenv, keypool.WithObserve(log.keyPoolEvent))
	}
	if err != nil {
		return built{}, err
	}
	log.keyPoolsLoaded(pools)
	models, err := vendors.Models(rts, keys, vendors.Deps{Client: client, Gates: gates, Pools: pools, Pods: pods.Table, OnResearchUnwrapped: unwrapped})
	if err != nil {
		return built{}, err
	}
	mapStore, err := mapStoreFrom(getenv, client)
	if err != nil {
		return built{}, err
	}
	zdr := getenv("BRAVE_ZDR_ENABLED") == "1" || strings.EqualFold(getenv("BRAVE_ZDR_ENABLED"), "true")
	placePhotos := placephotos.NewBrave(placephotos.Config{
		APIKey:     getenv("BRAVE_SEARCH_API_KEY"),
		ZDR:        zdr,
		HTTPClient: client,
		Images:     productimage.New(),
	})
	services := lookup.Services(lookup.Keys{
		CoinGecko:   getenv("COINGECKO_API_KEY"),
		OpenAlex:    getenv("OPENALEX_API_KEY"),
		Map:         mapStore,
		PlacePhotos: placePhotos,
	})
	pluginRelay, err := pluginsIn(attester, getenv, environment)
	if err != nil {
		return built{}, err
	}
	sealingKeys, err := worker.HoldKeys(identity, tasks)
	if err != nil {
		return built{}, err
	}
	receiptSigner, err := morsereceipt.NewSigner(environment)
	if err != nil {
		return built{}, err
	}
	var filter *tee.PrivacyFilter
	var veil *worker.PrivacyVeil
	if getenv(privacyFilterKeyEnv) != "" && (nitro.Name(attester) == "nsm" || environment == "dev") {
		calls, err := filterCalls(getenv(privacyFilterCallsEnv))
		if err != nil {
			return built{}, err
		}
		filter = tee.NewPrivacyFilter(getenv(privacyFilterKeyEnv), tee.Deps{Base: transport, Unpinned: client, Policy: attestation.NVIDIAPolicy(), Observe: log.attestation})
		veil = &worker.PrivacyVeil{Filter: filter, Cache: privacyveil.NewCache(privacyVeilCacheBytes, privacyVeilCacheTTL, time.Now), FilterCalls: calls}
	}
	var promptCheck *worker.PromptCheck
	if key := vendors.TinfoilKey(rts, keys); key != "" {
		checker = tee.NewPromptChecker(key, tinfoil.DecisionSmall, tee.Deps{Base: transport, Unpinned: client, Policy: attestation.NVIDIAPolicy(), Observe: log.attestation})
		promptCheck = &worker.PromptCheck{Scorer: checker, Pictures: checker, Characters: checker}
	}
	instance := rand.Text()
	seen := &routesSeen{worker: instance, mode: routesMode, boot: digest}
	inner, err := worker.NewInProcess(worker.Config{
		Models:              models,
		Retired:             file.Retired,
		Lookup:              lookup.New(services, client, time.Now),
		Plugins:             pluginRelay,
		Reports:             log,
		Sealing:             worker.Sealing{Keys: sealingKeys, Attest: gate.Attest, CacheSecret: gate.CacheSecret, ReceiptSigner: receiptSigner},
		Unpinned:            gates.Unpinned,
		TakeMorseHostEvents: gates.TakeMorseHostEvents,
		VendorPins: func() *worker.VendorPinsLag {
			lag, ok := pins.Lag()
			if !ok {
				return nil
			}
			return &worker.VendorPinsLag{Worker: instance, Newest: lag.Newest, Taken: lag.Taken, Behind: lag.Behind}
		},
		VendorPinsMode:    string(mode),
		RoutesData:        seen.report,
		RoutesDigest:      digest,
		PrivacyVeil:       veil,
		PromptCheck:       promptCheck,
		Clips:             clips,
		InEnclave:         enclave,
		PhalaPinsRequired: true,
		OneAttempt:        worker.OneAttemptIn(environment),
		CutRecord:         cutRecordIn(environment, log),
	})
	if err != nil {
		return built{}, err
	}
	front, err := doorOf(getenv, environment, gate, identity.PublicKey(), receiver, inner, log)
	if err != nil {
		return built{}, err
	}
	log.names = append(append(routeNames(rts), worker.LookupPattern, seal.Endpoint), slices.Collect(maps.Keys(services))...)
	for _, rt := range seal.Routes {
		log.names = append(log.names, rt.Pattern)
	}
	for _, scope := range gates.Scopes() {
		log.names = append(log.names, scope.String())
	}
	if filter != nil {
		log.names = append(log.names, filter.Scope())
	}
	if checker != nil {
		log.names = append(log.names, checker.Scope())
	}
	mux := http.NewServeMux()
	mux.Handle("/", worker.NewServer(inner, digest))
	gate.Register(mux)
	if front != nil {
		front.server.RegisterPrivateRefusals(mux)
	}
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: readHeaderTimeout, ErrorLog: discarded()}
	var vsockSrv *http.Server
	if vsockPort != 0 {
		vsockSrv = &http.Server{Handler: mux, ReadHeaderTimeout: readHeaderTimeout, ErrorLog: discarded()}
	}
	routesChecker := routesDataChecker(routesMode, bootRoutes{environment: environment, file: boot, floor: floor}, trust, trustedTime, getenv, func(e routesdata.Event) {
		if seen.see(e) {
			log.routesData(e)
		}
	})
	return built{server: srv, vsockServer: vsockSrv, vsockPort: vsockPort, inner: inner, gates: gates, pins: pins, morsePins: morsePins, pods: pods, routes: len(models), routesData: routesChecker, door: front, filter: filter, veil: veil, checker: checker}, nil
}

const taskKeyWait = 3 * time.Minute

func taskKeys(attester nitro.Attester, own *taskseal.Key, now time.Time) *taskseal.Holder {
	if _, enclave := attester.(nitro.NSM); !enclave {
		return taskseal.Settled(own, now)
	}
	held := taskseal.Pending(own, now)
	held.SettleAfter(taskKeyWait)
	return held
}

func filterCalls(value string) (int, error) {
	if value == "" {
		return worker.DefaultVeilFilterCalls, nil
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 {
		return 0, errors.New(privacyFilterCallsEnv + " must be the most Privacy Veil filter calls the worker has in flight at once, at least 1")
	}
	return n, nil
}

func doorFloor(value, environment string) (uint64, error) {
	if value == "" && environment == "dev" {
		return 0, nil
	}
	floor, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, errors.New("PROXY_DOOR_FLOOR must be the pins statement sequence the image was built at, the lowest a handoff admits")
	}
	return floor, nil
}

func (b built) shutdown(ctx context.Context) {
	var wg sync.WaitGroup
	if b.door != nil {
		wg.Go(func() {
			if b.door.server.Shutdown(ctx) != nil {
				b.door.server.Close()
			}
		})
	}
	if b.vsockServer != nil {
		wg.Go(func() {
			if b.vsockServer.Shutdown(ctx) != nil {
				b.vsockServer.Close()
			}
		})
	}
	wg.Go(func() {
		if b.server.Shutdown(ctx) != nil {
			b.server.Close()
		}
	})
	wg.Wait()
}

// pluginsIn builds the plugins' relay only for a worker in a Nitro enclave: a plugin's call carries the user's
// token for their account at a vendor, which a process the host can read must never hold.
func pluginsIn(attester nitro.Attester, getenv func(string) string, environment string) (*plugins.Relay, error) {
	if nitro.Name(attester) != "nsm" {
		return nil, nil
	}
	return plugins.New(plugins.Servers, getenv, environment, plugins.NewClient(), time.Now)
}

func routeNames(rts []routes.Route) []string {
	var names []string
	for _, served := range rts {
		for _, rt := range served.Upstreams() {
			names = append(names, rt.Model, string(rt.ID))
		}
	}
	return names
}

func main() {
	silenceStandardLogger()
	log := newLogger(os.Stderr, nil)
	w, err := buildWithEnviron(os.Getenv, os.Environ(), log)
	if err != nil {
		log.configFailed(err)
		os.Exit(exitBadConfig)
	}
	checkCtx, checked := context.WithTimeout(context.Background(), routesDataTimeout)
	w.routesData.Check(checkCtx)
	checked()
	gatesCtx, stopGates := context.WithCancel(context.Background())
	defer stopGates()
	w.gates.Run(gatesCtx)
	go w.pins.Run(gatesCtx)
	if w.gates.MorseHosts() {
		go w.morsePins.Run(gatesCtx)
	}
	go w.pods.Run(gatesCtx)
	go w.routesData.Recheck(gatesCtx, routesdata.Recheck{Every: routesdata.RecheckEvery, Timeout: routesdata.RecheckTimeout, Panicked: func(any) { log.log(routesDataRecheckPanicked, fields{}) }})
	if w.filter != nil {
		go w.filter.Run(gatesCtx)
		go logVeilFailures(gatesCtx, w.veil, log)
	}
	if w.checker != nil {
		go w.checker.Run(gatesCtx)
	}
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		signals := make(chan os.Signal, 1)
		signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
		<-signals
		log.log(shuttingDown, fields{Duration: shutdownGrace})
		ctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
		defer cancel()
		w.shutdown(ctx)
	}()
	if w.door != nil {
		go func() {
			if err := w.door.server.ListenAndServe(w.door.addr); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.log(doorServeFailed, fields{})
				os.Exit(exitServeFailed)
			}
		}()
	}
	if w.vsockServer != nil {
		ln, err := vsock.Listen(w.vsockPort)
		if err != nil {
			log.log(vsockListenFailed, fields{})
		} else {
			go func() {
				if err := w.vsockServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
					log.log(serveFailed, fields{})
				}
			}()
		}
	}
	log.log(listening, fields{Count: w.routes})
	if err := w.server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.log(serveFailed, fields{})
		os.Exit(exitServeFailed)
	}
	<-drained
	w.inner.Drain()
}

// logVeilFailures logs the Veils that failed each minute, as counts, so no line is timed to one request.
func logVeilFailures(ctx context.Context, veil *worker.PrivacyVeil, log *logger) {
	tick := time.NewTicker(privacyVeilLogEvery)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			if counts := veil.Failures(); len(counts) > 0 {
				log.privacyVeilFailures(counts)
			}
			if n := veil.Scanned(); n > 0 {
				log.privacyVeilScanned(n)
			}
			if counts := veil.Refusals(); len(counts) > 0 {
				log.privacyVeilRefusals(counts)
			}
			if n := veil.UnknownLabels(); n > 0 {
				log.privacyFilterLabelsUnknown(n)
			}
			log.privacyVeilReplyScans(veil.TakeReplyScans())
		case <-ctx.Done():
			return
		}
	}
}

func mapStoreFrom(getenv func(string) string, client *http.Client) (lookup.Source, error) {
	raw, access, secret := getenv("MAP_STORE_URL"), getenv("MAP_STORE_ACCESS_KEY_ID"), getenv("MAP_STORE_SECRET_ACCESS_KEY")
	if raw == "" && access == "" && secret == "" {
		return nil, nil
	}
	if raw == "" || access == "" || secret == "" {
		return nil, errors.New("MAP_STORE_URL, MAP_STORE_ACCESS_KEY_ID and MAP_STORE_SECRET_ACCESS_KEY are set together or not at all")
	}
	u, err := baseurl.Parse("MAP_STORE_URL", "https://<account>.r2.cloudflarestorage.com/<bucket>", raw)
	if err != nil {
		return nil, err
	}
	return basemap.FromBucket(&objectstore.Bucket{Endpoint: u, Region: cmp.Or(getenv("MAP_STORE_REGION"), "auto"), AccessKey: access, SecretKey: secret, Client: client}, time.Now), nil
}
