package door

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/clip"
	"morse/backend/internal/dialect"
	"morse/backend/internal/e2ee"
	"morse/backend/internal/enum"
	"morse/backend/internal/seal"
	"morse/backend/internal/upstream"
	"morse/backend/internal/uuid"
	"morse/backend/internal/worker"
)

type Config struct {
	Door           *Door
	SealTo         []byte
	Relay          *url.URL
	RequireProxyV2 bool
	ProxyPeers     []netip.Prefix
	Reports        Reporter
	DialRelay      func(ctx context.Context, network, addr string) (net.Conn, error)
	Clips          *clip.Receiver
	Now            func() time.Time
	Worker         *worker.InProcess
}

type Reporter interface {
	Listening()
	ConnectionRefused(ConnectionRefusal)
	RelayFailed(pattern string, f Failure)
}

type NopReporter struct{}

func (NopReporter) Listening()                          {}
func (NopReporter) ConnectionRefused(ConnectionRefusal) {}
func (NopReporter) RelayFailed(string, Failure)         {}

type Failure uint8

const (
	RelayUnreachable Failure = iota + 1
	ReplyUnsealed
	ReplyInvalid
	ReplyCut
)

var failureNames = enum.Names[Failure]{RelayUnreachable: "relay_unreachable", ReplyUnsealed: "reply_unsealed", ReplyInvalid: "reply_invalid", ReplyCut: "reply_cut"}

func (f Failure) String() string { return failureNames.String(f) }

type passage uint8

const (
	sealedPassage passage = iota + 1
	plainPassage
	carriedPassage
	preflightPassage
)

type route struct {
	passage passage
	limit   int64
	browser bool
	veil    bool
}

var browserRoutes = []string{
	worker.ChatPattern,
	"POST /v1/messages",
	"POST /v1/messages/count_tokens",
	"POST /v1/responses",
}

// why: a page on another site reads public discovery endpoints with a plain GET, which a browser sends without a
// preflight, so the door carries its Origin for the relay to answer.
var plainBrowserRoutes = []string{
	"GET /v1/catalog",
	"GET /v1/speeds",
	"GET /v1/speeds/{id...}",
	"GET /v1/models",
	"GET /v1/models/{id...}",
	"GET /v1/version",
	"GET /v1/attestation",
}

// why: browsers preflight GET requests that carry Authorization or x-api-key, so these plain GET routes carry
// Origin and also accept OPTIONS preflights forwarded to the relay.
var plainPreflightRoutes = []string{
	"GET /v1/models",
	"GET /v1/models/{id...}",
	"GET /v1/key",
	"GET /v1/receipts/{id}",
}

func passages() (map[string]route, error) {
	table := map[string]route{seal.Endpoint: {passage: carriedPassage, limit: seal.MaxBody + seal.Overhead}}
	for _, rt := range seal.Routes {
		switch {
		case rt.Sealed:
			table[rt.Pattern] = route{passage: sealedPassage, limit: sealedLimit(rt.Pattern)}
		case strings.HasPrefix(rt.Pattern, http.MethodGet+" "):
			table[rt.Pattern] = route{passage: plainPassage}
		default:
			return nil, fmt.Errorf("door: the plain route %q may carry a body, which the door forwards only inside a seal", rt.Pattern)
		}
	}
	for _, pattern := range browserRoutes {
		rt, ok := table[pattern]
		if !ok || rt.passage != sealedPassage {
			return nil, fmt.Errorf("door: the browser route %q is not a sealed route", pattern)
		}
		rt.browser = true
		table[pattern] = rt
		_, path, _ := strings.Cut(pattern, " ")
		table[http.MethodOptions+" "+path] = route{passage: preflightPassage, browser: true}
	}
	for _, pattern := range worker.VeilPatterns {
		rt, ok := table[pattern]
		if !ok || rt.passage != sealedPassage {
			return nil, fmt.Errorf("door: the Privacy Veil's route %q is not a sealed route", pattern)
		}
		rt.veil = true
		table[pattern] = rt
	}
	for _, pattern := range plainBrowserRoutes {
		rt, ok := table[pattern]
		if !ok || rt.passage != plainPassage {
			return nil, fmt.Errorf("door: the browser route %q is not a plain route", pattern)
		}
		rt.browser = true
		table[pattern] = rt
	}
	for _, pattern := range plainPreflightRoutes {
		rt, ok := table[pattern]
		if !ok || rt.passage != plainPassage {
			return nil, fmt.Errorf("door: the browser preflight route %q is not a plain route", pattern)
		}
		rt.browser = true
		table[pattern] = rt
		_, path, _ := strings.Cut(pattern, " ")
		table[http.MethodOptions+" "+path] = route{passage: preflightPassage, browser: true}
	}
	return table, nil
}

func sealedLimit(pattern string) int64 {
	if inner, capped := worker.SealedBodyCaps[pattern]; capped {
		return min(int64(inner), seal.MaxBody)
	}
	return seal.MaxBody
}

var sealedMethod, sealedPath, _ = strings.Cut(seal.Endpoint, " ")

type limits struct {
	proxyHeader    time.Duration
	holdSeconds    int
	header         time.Duration
	bodyGrace      time.Duration
	bodyRamp       time.Duration
	bodyRate       int64
	idle           time.Duration
	bodyBytes      int64
	clientBytes    int64
	smallBody      int64
	smallBytes     int64
	smallClient    int64
	conns          int
	line           int
	clientConns    int
	requests       int
	clientRequests int
	replyStall     time.Duration
	relayIdle      time.Duration
	relayAnswer    time.Duration
}

const (
	maxBodyBytesInFlight = 4 * seal.MaxBody
	maxClientBodyBytes   = maxBodyBytesInFlight / 4
	maxSmallBody         = 1 << 20
	maxSmallBytes        = 64 * maxSmallBody
	maxClientSmallBytes  = 2 * maxSmallBody
	minBodyRate          = 18 << 10
	maxConnections       = 2560
	maxUnnamed           = 1024
	maxClientConnections = 80
	maxRequests          = 2048
	maxClientRequests    = 64
)

var defaultLimits = limits{proxyHeader: 5 * time.Second, holdSeconds: 1, header: 10 * time.Second, bodyGrace: 5 * time.Second, bodyRamp: 3 * time.Second, bodyRate: minBodyRate, idle: 15 * time.Second, bodyBytes: maxBodyBytesInFlight, clientBytes: maxClientBodyBytes, smallBody: maxSmallBody, smallBytes: maxSmallBytes, smallClient: maxClientSmallBytes, conns: maxConnections, line: maxUnnamed, clientConns: maxClientConnections, requests: maxRequests, clientRequests: maxClientRequests, replyStall: 10 * time.Second, relayIdle: 30 * time.Second, relayAnswer: 31 * time.Minute}

const (
	maxHeaderBytes = 16 << 10
	replyChunk     = 8 << 10
)

var errBudgetSpent = errors.New("door: the budget of request body bytes in flight is spent")

type pool struct {
	mu      sync.Mutex
	most    int64
	held    int64
	total   int64
	share   int64
	clients map[netip.Prefix]int64
}

type budget struct{ small, large pool }

func (b *budget) pools() [2]*pool { return [2]*pool{&b.small, &b.large} }

func (p *pool) take(client netip.Prefix, n int64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.held+n > p.total || p.clients[client]+n > p.share {
		return false
	}
	if p.clients == nil {
		p.clients = map[netip.Prefix]int64{}
	}
	p.held += n
	p.clients[client] += n
	return true
}

func (p *pool) give(client netip.Prefix, n int64) {
	if n == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.held -= n
	if p.clients[client] -= n; p.clients[client] == 0 {
		delete(p.clients, client)
	}
}

func clientOf(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap()
	bits := 64
	if addr.Is4() {
		bits = 32
	}
	client, _ := addr.Prefix(bits)
	return client
}

type flight struct {
	budget *budget
	client netip.Prefix
	pool   *pool
	n      int64
}

func (f *flight) cover(n int64) bool {
	if n <= f.n {
		return true
	}
	if f.pool != nil && n <= f.pool.most && f.pool.take(f.client, n-f.n) {
		f.n = n
		return true
	}
	f.release()
	for _, p := range f.budget.pools() {
		if n <= p.most && p.take(f.client, n) {
			f.pool, f.n = p, n
			return true
		}
	}
	return false
}

func (f *flight) handoff() flight {
	held := *f
	f.pool, f.n = nil, 0
	return held
}

func (f *flight) release() {
	if f.pool != nil {
		f.pool.give(f.client, f.n)
	}
	f.pool, f.n = nil, 0
}

var (
	errNoBearer           = apierr.Invalid(http.StatusUnauthorized, "invalid_api_key", "This request carries no API key in a form Morse reads. Send the key in the Authorization header as Bearer <key>, or in the x-api-key header.")
	errIPConcurrencyLimit = apierr.Error{Status: http.StatusTooManyRequests, Type: "rate_limit_error", Code: "ip_concurrency_limit_exceeded", Message: "Too many concurrent requests from this address. Retry after the time in the Retry-After header."}
	errDoorRequestsFull   = apierr.Error{Status: http.StatusServiceUnavailable, Type: "server_error", Code: "server_busy", Message: "The door is serving as many concurrent requests as it can hold. Retry after the time in the Retry-After header."}
	errBodiesInFlight     = apierr.Error{Status: http.StatusServiceUnavailable, Type: "server_error", Code: "server_busy", Message: "The door is reading as many request bodies as it can hold, from this address or from all. Retry after the time in the Retry-After header."}
	errClientUnknown      = apierr.Error{Status: http.StatusInternalServerError, Type: "server_error", Code: "door_client_unknown", Message: "The door could not tell which address the request came from."}
	errBodyUnread         = apierr.Invalid(http.StatusBadRequest, "invalid_request_body", "The request body could not be read.")
	errPlainBody          = apierr.Invalid(http.StatusBadRequest, "invalid_request_body", "The door forwards a GET only without a body.")
	errBodyTimeout        = apierr.Invalid(http.StatusRequestTimeout, "request_timeout", "The request body arrived slower than the door's floor rate.")
	errRelayUnreachable   = apierr.Error{Status: http.StatusBadGateway, Type: "upstream_error", Code: "upstream_unreachable", Message: "The relay behind the door could not be reached."}
	errReplyUnsealed      = apierr.Error{Status: http.StatusBadGateway, Type: "upstream_error", Code: "sealed_reply_missing", Message: "The relay answered without sealing its reply."}
	errHeadTooLarge       = apierr.Invalid(http.StatusRequestURITooLong, "request_head_too_large", "The request's path, content headers and privacy_veil are too long to seal.")
	errReplyInvalid       = apierr.Error{Status: http.StatusBadGateway, Type: "upstream_error", Code: "sealed_reply_invalid", Message: "The relay's sealed reply does not open."}
)

type requestGate struct {
	mu      sync.Mutex
	held    int
	total   int
	share   int
	clients map[netip.Prefix]int
}

func (g *requestGate) take(client netip.Prefix) (ConnectionRefusal, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.clients[client] >= g.share {
		return ClientRequestsFull, false
	}
	if g.held >= g.total {
		return DoorRequestsFull, false
	}
	if g.clients == nil {
		g.clients = map[netip.Prefix]int{}
	}
	g.held++
	g.clients[client]++
	return 0, true
}

func (g *requestGate) give(client netip.Prefix) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.held--
	if g.clients[client]--; g.clients[client] == 0 {
		delete(g.clients, client)
	}
}

type Server struct {
	door             *Door
	sealTo           []byte
	relay            string
	proxyV2          bool
	peers            []netip.Prefix
	reports          Reporter
	client           *http.Client
	server           *http.Server
	limits           limits
	now              func() time.Time
	budget           budget
	requests         requestGate
	refusals         ownRefusals
	entrance         *entrance
	closed           chan struct{}
	once             sync.Once
	worker           *worker.InProcess
	directOn         atomic.Bool
	v21On            atomic.Bool
	settings         atomic.Bool
	podSettings      atomic.Bool
	ultra1214Cutover atomic.Bool
}

func NewServer(c Config) (*Server, error) {
	switch {
	case c.Door == nil:
		return nil, errors.New("door: a server needs the Door that holds its key")
	case len(c.SealTo) == 0:
		return nil, errors.New("door: a server needs the key it seals each request to")
	case c.Relay == nil:
		return nil, errors.New("door: a server needs the relay it hands each request to")
	}
	table, err := passages()
	if err != nil {
		return nil, err
	}
	s := &Server{door: c.Door, sealTo: bytes.Clone(c.SealTo), relay: strings.TrimSuffix(c.Relay.String(), "/"), proxyV2: c.RequireProxyV2, peers: slices.Clone(c.ProxyPeers), reports: c.Reports, limits: defaultLimits, now: c.Now, entrance: &entrance{}, closed: make(chan struct{}), worker: c.Worker}
	if s.reports == nil {
		s.reports = NopReporter{}
	}
	if s.now == nil {
		s.now = time.Now
	}
	dial := c.DialRelay
	if dial == nil {
		dial = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	}
	s.client = &http.Client{Transport: &http.Transport{
		DialContext:        dial,
		DisableCompression: true,
	}}
	mux := http.NewServeMux()
	for pattern, rt := range table {
		mux.HandleFunc(pattern, s.pass(pattern, rt))
	}
	if c.Clips != nil {
		mux.HandleFunc(clip.UploadPattern, s.receiveClip(c.Clips))
		mux.HandleFunc(clip.RefPattern, s.serveRef(c.Clips))
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.refuseOwn(w, r, apierr.Invalid(http.StatusNotFound, "not_found", s.notServed(r)))
	})
	s.server = &http.Server{
		Handler:        mux,
		TLSConfig:      &tls.Config{GetCertificate: c.Door.certificate, MinVersion: tls.VersionTLS12},
		MaxHeaderBytes: maxHeaderBytes,
		Protocols:      new(http.Protocols),
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams:          100,
			MaxReadFrameSize:              64 << 10,
			MaxDecoderHeaderTableSize:     16 << 10,
			MaxReceiveBufferPerStream:     256 << 10,
			MaxReceiveBufferPerConnection: 2 << 20,
			SendPingTimeout:               30 * time.Second,
			PingTimeout:                   15 * time.Second,
			WriteByteTimeout:              s.limits.replyStall,
		},
	}
	s.server.Protocols.SetHTTP1(true)
	s.server.Protocols.SetHTTP2(true)
	return s, nil
}

// ListenAndServe binds addr only once the door has a certificate to serve,
// which is never before the log is proven to hold the boot's record. Until
// then nothing listens, so a client's connection is refused by the kernel.
func (s *Server) ListenAndServe(addr string) error {
	select {
	case <-s.door.Ready():
	case <-s.closed:
		return http.ErrServerClosed
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.reports.Listening()
	return s.serve(ln)
}

func (s *Server) Serve(ln net.Listener) error {
	select {
	case <-s.door.Ready():
	case <-s.closed:
		ln.Close()
		return http.ErrServerClosed
	}
	s.reports.Listening()
	return s.serve(ln)
}

func (s *Server) serve(ln net.Listener) error {
	if s.limits.holdSeconds > 0 {
		if err := holdUntilData(ln, s.limits.holdSeconds); err != nil {
			ln.Close()
			return fmt.Errorf("door: TCP_DEFER_ACCEPT on the listener: %w", err)
		}
	}
	e := s.entrance
	e.proxyV2, e.peers, e.timeout, e.handshake, e.report = s.proxyV2, s.peers, s.limits.proxyHeader, s.limits.header, s.reports.ConnectionRefused
	e.most, e.line, e.share = s.limits.conns, s.limits.line, s.limits.clientConns
	s.server.ConnState, s.server.ConnContext = s.entrance.track, withConn
	s.server.ReadHeaderTimeout, s.server.ReadTimeout, s.server.IdleTimeout = s.limits.header, s.limits.header, s.limits.idle
	if s.server.HTTP2 != nil {
		s.server.HTTP2.WriteByteTimeout = s.limits.replyStall
	}
	s.requests.total, s.requests.share = s.limits.requests, s.limits.clientRequests
	relay := s.client.Transport.(*http.Transport)
	relay.IdleConnTimeout, relay.ResponseHeaderTimeout = s.limits.relayIdle, s.limits.relayAnswer
	s.budget.small.most, s.budget.small.total, s.budget.small.share = s.limits.smallBody, s.limits.smallBytes, s.limits.smallClient
	s.budget.large.most, s.budget.large.total, s.budget.large.share = s.limits.bodyBytes, s.limits.bodyBytes, s.limits.clientBytes
	return s.server.ServeTLS(gate{Listener: ln, e: s.entrance}, "", "")
}

func (s *Server) Shutdown(ctx context.Context) error {
	s.once.Do(func() { close(s.closed) })
	return s.server.Shutdown(ctx)
}

func (s *Server) Close() error {
	s.once.Do(func() { close(s.closed) })
	return s.server.Close()
}

func (s *Server) pass(pattern string, rt route) http.HandlerFunc {
	d := worker.Dialects[pattern]
	return func(w http.ResponseWriter, r *http.Request) {
		w = d.Errors(w)
		apiKeyAsBearer(r.Header)
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			s.refuseOwn(w, r, errClientUnknown)
			return
		}
		client := clientOf(peer.Addr())
		if why, ok := s.requests.take(client); !ok {
			s.reports.ConnectionRefused(why)
			apierr.SetRetryAfter(w, time.Second)
			if r.ProtoMajor == 1 {
				w.Header().Set("Connection", "close")
			}
			if why == DoorRequestsFull {
				s.refuseOwn(w, r, errDoorRequestsFull)
			} else {
				s.refuseOwn(w, r, errIPConcurrencyLimit)
			}
			return
		}
		defer s.requests.give(client)
		var body seal.Inner
		f := &flight{budget: &s.budget, client: client}
		defer f.release()
		if rt.passage == plainPassage && r.ContentLength != 0 {
			s.refuseOwn(w, r, errPlainBody)
			return
		}
		if rt.passage == sealedPassage || rt.passage == carriedPassage {
			if !bearerShaped(r.Header) {
				s.refuseOwn(w, r, errNoBearer)
				return
			}
			if body, err = s.readBody(w, r, rt.limit, f); err != nil {
				s.refuseOwn(w, r, bodyRefusal(w, err))
				return
			}
		}
		if rt.passage == sealedPassage {
			if err := e2ee.CheckRequest(r.Header.Values); err != nil {
				if e2eeErr, ok := errors.AsType[*e2ee.Error](err); ok {
					s.refuseOwn(w, r, apierr.Invalid(http.StatusBadRequest, e2eeErr.Type, e2eeErr.Message))
					return
				}
				s.refuseOwn(w, r, apierr.ErrInvalidRequest)
				return
			}
		}
		s.entrance.markBusy(r.Context())
		if rt.passage == sealedPassage && s.useDirect() && isKeyBearer(r.Header) {
			if !s.passDirect(w, r, pattern, rt, peer.Addr(), body) {
				return
			}
		}
		resp, cek, err := s.send(r, rt, peer.Addr(), body, f)
		if err != nil {
			if r.Context().Err() != nil {
				// why: a client that closed its side may still read; a handler that returns unwritten sends it an
				// empty 200, which reads as a whole reply.
				panic(http.ErrAbortHandler)
			}
			if errors.Is(err, seal.ErrHeadTooLarge) {
				s.refuseOwn(w, r, errHeadTooLarge)
				return
			}
			if errors.Is(err, upstream.ErrUnreachable) {
				s.reports.RelayFailed(pattern, RelayUnreachable)
			}
			s.refuseOwn(w, r, errRelayUnreachable)
			return
		}
		defer resp.Body.Close()
		s.heardSwitches(resp.Header)
		s.answer(w, r, resp, cek, pattern)
	}
}

func (s *Server) receiveClip(clips *clip.Receiver) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		rc.SetReadDeadline(time.Now().Add(s.limits.bodyGrace))
		r.Body = io.NopCloser(&flooredBody{Reader: r.Body, rc: rc, ramp: s.limits.bodyRamp, rate: s.limits.bodyRate})
		s.entrance.markBusy(r.Context())
		clips.ServeHTTP(w, r)
	}
}

func (s *Server) serveRef(clips *clip.Receiver) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.entrance.markBusy(r.Context())
		clips.ServeRefWithStall(w, r, s.limits.replyStall)
	}
}

type flooredBody struct {
	io.Reader
	rc    *http.ResponseController
	first time.Time
	ramp  time.Duration
	rate  int64
	read  int64
}

func (b *flooredBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if b.read == 0 && n > 0 {
		b.first = time.Now()
	}
	b.read += int64(n)
	switch {
	case err == io.EOF:
		b.rc.SetReadDeadline(time.Time{})
	case n > 0:
		b.rc.SetReadDeadline(b.first.Add(b.ramp + time.Duration(b.read)*time.Second/time.Duration(b.rate)))
	}
	return n, err
}

func apiKeyAsBearer(h http.Header) {
	if key := strings.TrimSpace(h.Get(dialect.HeaderAPIKey)); key != "" && h.Get("Authorization") == "" {
		h.Set("Authorization", "Bearer "+key)
	}
}

const (
	headerRequestID          = "X-Request-Id"
	headerAnthropicRequestID = "Request-Id"
)

func isMessagesRequest(r *http.Request, pattern string) bool {
	if pattern == worker.MessagesPattern || pattern == worker.TokenCountPattern {
		return true
	}
	return r != nil && r.Method == http.MethodPost && (r.URL.Path == "/v1/messages" || r.URL.Path == "/v1/messages/count_tokens")
}

func (s *Server) ensureRequestID(h http.Header, r *http.Request, pattern string) {
	id := h.Get(headerRequestID)
	if id == "" {
		id = uuid.Format(uuid.NewV7(s.now()))
		h.Set(headerRequestID, id)
	}
	if isMessagesRequest(r, pattern) {
		h.Set(headerAnthropicRequestID, id)
	}
}

func isAnthropicMessagesPath(r *http.Request, pattern string) bool {
	if pattern == "POST /v1/messages" {
		return true
	}
	return r != nil && r.Method == http.MethodPost && r.URL.Path == "/v1/messages"
}

func (s *Server) mirrorAnthropicRateLimit(h http.Header, r *http.Request, pattern string) {
	if !isAnthropicMessagesPath(r, pattern) {
		return
	}
	now := s.now()
	mirrorAnthropicDimension(h, now, "Requests", "requests")
	mirrorAnthropicDimension(h, now, "Input-Tokens", "input-tokens")
	mirrorAnthropicDimension(h, now, "Output-Tokens", "output-tokens")
}

func mirrorAnthropicDimension(h http.Header, now time.Time, srcSuffix, dstName string) {
	dstPrefix := "anthropic-ratelimit-" + dstName + "-"
	if h.Get(dstPrefix+"limit") != "" {
		return
	}
	limit := h.Get("X-Ratelimit-Limit-" + srcSuffix)
	if limit == "" {
		return
	}
	h.Set(dstPrefix+"limit", limit)
	if remaining := h.Get("X-Ratelimit-Remaining-" + srcSuffix); remaining != "" {
		h.Set(dstPrefix+"remaining", remaining)
	}
	if reset := h.Get("X-Ratelimit-Reset-" + srcSuffix); reset != "" {
		if d, err := time.ParseDuration(reset); err == nil {
			h.Set(dstPrefix+"reset", now.Add(max(d, 0)).UTC().Format(time.RFC3339))
		}
	}
}

// why: the server sets these on every reply it makes, and a reply the door makes itself never reaches the server.
func (s *Server) refuseOwn(w http.ResponseWriter, r *http.Request, e apierr.Error) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
	s.ensureRequestID(w.Header(), r, "")
	s.countRefusal(r, e)
	apierr.WriteError(w, e)
}

func bearerShaped(h http.Header) bool {
	scheme, token, ok := strings.Cut(h.Get("Authorization"), " ")
	return ok && strings.EqualFold(scheme, "Bearer") && strings.TrimSpace(token) != ""
}

const firstRoom = 32 << 10

func (s *Server) readBody(w http.ResponseWriter, r *http.Request, limit int64, f *flight) (seal.Inner, error) {
	var body seal.Inner
	if r.ContentLength > limit {
		return body, &http.MaxBytesError{Limit: limit}
	}
	declared := r.ContentLength >= 0
	if declared {
		limit = r.ContentLength
	}
	rc := http.NewResponseController(w)
	rc.SetReadDeadline(time.Now().Add(s.limits.bodyGrace))
	var in io.Reader = &flooredBody{Reader: http.MaxBytesReader(w, r.Body, limit), rc: rc, ramp: s.limits.bodyRamp, rate: s.limits.bodyRate}
	if limit > 0 {
		var first [1]byte
		switch _, err := io.ReadFull(in, first[:]); {
		case !declared && errors.Is(err, io.EOF):
			body.Grow(0)
			return body, nil
		case err != nil:
			return body, err
		}
		in = io.MultiReader(bytes.NewReader(first[:]), in)
	}
	s.entrance.markBusy(r.Context())
	for {
		room := limit
		if !declared {
			room = min(limit, max(2*int64(body.Room()), firstRoom))
			if int64(body.Room()) < s.limits.smallBody {
				room = min(room, s.limits.smallBody)
			}
		}
		if !f.cover(room) {
			return body, errBudgetSpent
		}
		body.Grow(int(room))
		err := body.Fill(in)
		switch {
		case errors.Is(err, io.EOF):
			return body, nil
		case err != nil:
			return body, err
		case room == limit:
			var probe [1]byte
			if _, err := in.Read(probe[:]); !errors.Is(err, io.EOF) {
				return body, cmp.Or(err, error(&http.MaxBytesError{Limit: limit}))
			}
			return body, nil
		case room == s.limits.smallBody:
			var probe [1]byte
			switch _, err := io.ReadFull(in, probe[:]); {
			case errors.Is(err, io.EOF):
				return body, nil
			case err != nil:
				return body, err
			}
			in = io.MultiReader(bytes.NewReader(probe[:]), in)
		}
	}
}

func bodyRefusal(w http.ResponseWriter, err error) apierr.Error {
	var tooLarge *http.MaxBytesError
	var timeout net.Error
	switch {
	case errors.Is(err, errBudgetSpent):
		apierr.SetRetryAfter(w, time.Second)
		return errBodiesInFlight
	case errors.As(err, &tooLarge):
		return apierr.ErrRequestTooLarge
	case errors.As(err, &timeout) && timeout.Timeout():
		return errBodyTimeout
	}
	return errBodyUnread
}

func (s *Server) send(r *http.Request, rt route, client netip.Addr, inner seal.Inner, f *flight) (*http.Response, *[32]byte, error) {
	method, target, body := r.Method, r.URL.RequestURI(), inner.Body()
	var cek *[32]byte
	if rt.passage == sealedPassage {
		head := seal.Head{Method: r.Method, Path: target, Headers: flatten(worker.ContentHeaders(r.Header)), TS: s.now().Unix()}
		if rt.veil {
			s.veil(&head, r, body)
		}
		sealed, key, err := inner.Seal([][]byte{s.sealTo}, head)
		if err != nil {
			return nil, nil, err
		}
		body, cek, method, target = sealed, &key, sealedMethod, sealedPath
	}
	req, err := http.NewRequestWithContext(r.Context(), method, s.relay+target, http.NoBody)
	if err != nil {
		return nil, nil, err
	}
	if len(body) > 0 {
		req.Body, req.ContentLength = &sentBody{buf: body, flight: f.handoff()}, int64(len(body))
	}
	req.Header = outerHeader(r.Header, rt, client, s.door.hostOf(r))
	resp, err := upstream.Do(s.client, req)
	if err != nil {
		return nil, nil, err
	}
	return resp, cek, nil
}

type sentBody struct {
	mu     sync.Mutex
	buf    []byte
	off    int
	flight flight
}

func (b *sentBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.off >= len(b.buf) {
		return 0, io.EOF
	}
	n := copy(p, b.buf[b.off:])
	b.off += n
	return n, nil
}

func (b *sentBody) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf, b.off = nil, 0
	b.flight.release()
	return nil
}

func flatten(h http.Header) map[string]string {
	flat := make(map[string]string, len(h))
	for name, values := range h {
		flat[name] = values[0]
	}
	return flat
}

func outerHeader(in http.Header, rt route, client netip.Addr, host string) http.Header {
	out := http.Header{}
	copyHeader(out, in, "Authorization")
	switch rt.passage {
	case plainPassage:
		copyHeader(out, in, "Accept")
	case carriedPassage:
		copyHeader(out, in, "Content-Type")
	case sealedPassage:
		out.Set("Content-Type", seal.ContentType)
		out.Set(seal.DoorSealed, "1")
	case preflightPassage:
		copyHeader(out, in, "Access-Control-Request-Method")
		copyHeader(out, in, "Access-Control-Request-Headers")
	}
	if rt.browser {
		copyHeader(out, in, "Origin")
	}
	out.Set(seal.DoorClientAddress, client.Unmap().WithZone("").String())
	if host != "" {
		out.Set(seal.DoorHost, host)
	}
	return out
}

func copyHeader(dst, src http.Header, name string) {
	if values := src.Values(name); len(values) > 0 {
		dst[name] = slices.Clone(values)
	}
}

var hopByHop = []string{"Content-Length", "Transfer-Encoding", "Connection"}

func (s *Server) answer(w http.ResponseWriter, r *http.Request, resp *http.Response, cek *[32]byte, pattern string) {
	sealed := resp.Header.Get("Content-Type") == seal.ContentType
	status, body := resp.StatusCode, io.Reader(resp.Body)
	allowOuter := func(name string) bool { return !slices.Contains(hopByHop, name) }
	var inner http.Header
	switch {
	case cek != nil && !sealed && status < http.StatusBadRequest:
		s.reports.RelayFailed(pattern, ReplyUnsealed)
		s.refuseOwn(w, r, errReplyUnsealed)
		return
	case cek != nil && sealed:
		reply, err := seal.OpenReply(resp.Body, *cek)
		if err != nil {
			s.reports.RelayFailed(pattern, ReplyInvalid)
			s.refuseOwn(w, r, errReplyInvalid)
			return
		}
		status, body, inner, allowOuter = reply.Head.Status, reply, reply.Head.Headers, seal.AllowedRelayReplyHeader
	}
	for name, values := range resp.Header {
		if allowOuter(name) {
			w.Header()[name] = values
		}
	}
	for name, values := range inner {
		w.Header()[http.CanonicalHeaderKey(name)] = values
	}
	if w.Header().Get("Strict-Transport-Security") == "" {
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
	}
	s.ensureRequestID(w.Header(), r, pattern)
	s.mirrorAnthropicRateLimit(w.Header(), r, pattern)
	w.WriteHeader(status)
	if err := stream(w, body, s.limits.replyStall); err != nil {
		if r.Context().Err() == nil {
			s.reports.RelayFailed(pattern, ReplyCut)
		}
		// why: ending normally would close a cut reply cleanly, so a client that closed only its side reads it as whole.
		panic(http.ErrAbortHandler)
	}
}

func stream(w http.ResponseWriter, r io.Reader, stall time.Duration) error {
	rc := http.NewResponseController(w)
	buf := make([]byte, replyChunk)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			rc.SetWriteDeadline(time.Now().Add(stall))
			if _, werr := w.Write(buf[:n]); werr != nil {
				return nil
			}
			rc.Flush()
			_ = rc.SetWriteDeadline(time.Time{})
		}
		switch {
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return err
		}
	}
}

// why: a client whose base URL leaves out /v1 calls an API path at the root; the hint names the address it meant, at
// this door's own name alone, never a Host header it does not serve.
var unversioned = []string{"/chat/completions", "/responses", "/models", "/messages", "/speeds", "/key", "/version", "/attestation"}

func (s *Server) notServed(r *http.Request) string {
	said := fmt.Sprintf("Morse does not serve %s %s at this address.", r.Method, r.URL.Path)
	host := s.door.hostOf(r)
	if host == "" {
		return said
	}
	path := r.URL.Path
	if path == "/embeddings" || path == "/v1/embeddings" {
		return said + " Morse does not offer an embeddings endpoint."
	}
	if path == "/completions" || path == "/v1/completions" {
		return said + " Morse does not offer the legacy completions endpoint; use POST https://" + host + "/v1/chat/completions instead."
	}
	if strings.HasPrefix(path, "/v1/v1/") {
		fixed := strings.TrimPrefix(path, "/v1")
		if fixed == "/v1/messages" || strings.HasPrefix(fixed, "/v1/messages/") {
			return said + " Did you mean https://" + host + fixed + "? Set the Anthropic SDK's base URL to https://" + host + ", with no /v1."
		}
		return said + " Did you mean https://" + host + fixed + "? Remove the duplicate /v1 from your base URL or request path."
	}
	for _, p := range unversioned {
		if path == p || strings.HasPrefix(path, p+"/") {
			base := "https://" + host + "/v1"
			if p == "/messages" {
				return said + " Did you mean " + base + path + "? Set the Anthropic SDK's base URL to https://" + host + ", with no /v1."
			}
			return said + " Did you mean " + base + path + "? Set your client's base URL to " + base + "."
		}
	}
	return said
}
