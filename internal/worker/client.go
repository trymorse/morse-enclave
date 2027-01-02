package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/billing/measure"
	"morse/backend/internal/catalog"
	"morse/backend/internal/charactercheck"
	"morse/backend/internal/chat"
	"morse/backend/internal/dialect"
	"morse/backend/internal/health"
	"morse/backend/internal/jobs"
	"morse/backend/internal/media"
	"morse/backend/internal/morsereceipt"
	"morse/backend/internal/seal"
	"morse/backend/internal/taskseal"
	"morse/backend/internal/upstream"
	"morse/backend/internal/worker/taskrun"
)

type Client struct {
	base            string
	http            *http.Client
	mu              sync.Mutex
	draining        bool
	counting        map[Handle]struct{}
	counts          sync.WaitGroup
	syncedCasts     map[string]struct{}
	castSyncRetryAt time.Time
}

const (
	cutTimeout    = 10 * time.Second
	pollTimeout   = 30 * time.Second
	castRetryWait = 30 * time.Second
	// lateTimeout bounds the wait for a try a run left running, which ends by its stall deadline.
	lateTimeout = 30 * time.Minute
)

// An enclave that dies leaves no one to close its end of the tun, so only keepalive probes
// notice; Go's defaults take about 165 s, and the client's reply hangs for all of it.
func HTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 2 * time.Second, Interval: time.Second, Count: 3}}
	return &http.Client{Transport: &http.Transport{DialContext: dialer.DialContext, MaxIdleConnsPerHost: 64, IdleConnTimeout: 90 * time.Second, ReadBufferSize: upstream.TrailerRoom}}
}

func NewClient(base string, client *http.Client) *Client {
	return &Client{base: strings.TrimSuffix(base, "/"), http: client, counting: map[Handle]struct{}{}, syncedCasts: map[string]struct{}{}}
}

func isChatOpenPath(method, path string) bool {
	if method == "" {
		method = http.MethodPost
	}
	return slices.Contains(VeilPatterns, method+" "+path)
}

func isCastUnknown(err error) bool {
	var refusal apierr.Error
	return errors.As(err, &refusal) && refusal.Code == ErrCastUnknown.Code
}

func (c *Client) prepareCast(ctx context.Context, cast chat.Cast, needed bool) (chat.Cast, string) {
	if !needed {
		return chat.Cast{}, ""
	}
	digest := cast.Digest()
	if digest == "" {
		return chat.Cast{}, ""
	}
	c.mu.Lock()
	if !c.castSyncRetryAt.IsZero() && time.Now().Before(c.castSyncRetryAt) {
		c.mu.Unlock()
		return cast, ""
	}
	if _, ok := c.syncedCasts[digest]; ok {
		c.mu.Unlock()
		return chat.Cast{}, digest
	}
	c.mu.Unlock()
	if err := c.syncCast(ctx, cast, digest); err != nil {
		return cast, ""
	}
	return chat.Cast{}, digest
}

func (c *Client) forgetCast(digest string) {
	if digest == "" {
		return
	}
	c.mu.Lock()
	delete(c.syncedCasts, digest)
	c.mu.Unlock()
}

func (c *Client) syncCast(ctx context.Context, cast chat.Cast, digest string) error {
	raw, err := json.Marshal(castWire{Prompts: cast.Prompts(), Rules: cast.Rules()})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/cast", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := upstream.Do(c.http, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		c.mu.Lock()
		c.castSyncRetryAt = time.Now().Add(castRetryWait)
		c.mu.Unlock()
		return errors.New("worker: /cast not supported")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("worker: /cast status %d", resp.StatusCode)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxWireBody))
	c.mu.Lock()
	if c.syncedCasts == nil {
		c.syncedCasts = map[string]struct{}{}
	}
	if len(c.syncedCasts) >= maxCachedCasts {
		clear(c.syncedCasts)
	}
	c.syncedCasts[digest] = struct{}{}
	c.mu.Unlock()
	return nil
}

func (c *Client) Routes(ctx context.Context) (Served, error) {
	data, _, err := c.get(ctx, "/routes")
	if err != nil {
		return Served{}, err
	}
	var reply Served
	err = json.Unmarshal(data, &reply)
	return reply, err
}

func (c *Client) call(req *http.Request) ([]byte, http.Header, error) {
	resp, err := upstream.Do(c.http, req)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", apierr.ErrUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.Header.Get(headerDirectRefusal) != "" {
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxWireBody))
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %w", apierr.ErrUnavailable, err)
		}
		return nil, resp.Header, DoorRefusal{Status: resp.StatusCode, Body: data}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, wireRefusal(resp)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxWireBody))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", apierr.ErrUnavailable, err)
	}
	return data, resp.Header, nil
}

func (c *Client) get(ctx context.Context, path string) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return nil, nil, err
	}
	return c.call(req)
}

func (c *Client) Open(ctx context.Context, o Opening) (Admission, error) {
	body, err := wholeBody(ctx, o.Body)
	if err != nil {
		return nil, err
	}
	needCast := isChatOpenPath(o.Method, o.Path)
	for attempt := range 2 {
		if attempt > 0 {
			if seeker, ok := body.(io.Seeker); ok {
				if _, err := seeker.Seek(0, io.SeekStart); err != nil {
					return nil, err
				}
			}
		}
		cast, castDigest := c.prepareCast(ctx, o.Cast, needCast)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/open", body)
		if err != nil {
			return nil, err
		}
		for name, values := range o.Header {
			req.Header[name] = values
		}
		req.Header.Set(headerMethod, o.Method)
		req.Header.Set(headerPath, o.Path)
		req.Header.Set(headerQuery, o.Query)
		encodeOpeningWire(req.Header, cast, openingWire{CastDigest: castDigest, Launch: o.Launch, Own: o.Own, Writing: o.Writing, KeyCaller: o.KeyCaller, KeySettings: o.KeySettings, CallerHost: o.CallerHost, Country: o.Country, Veil: o.PrivacyVeil, PhalaE2EEV21: o.PhalaE2EEV21, ModelFallbacks: o.ModelFallbacks, UltraPodSettings: o.UltraPodSettings, Ultra1214Cutover: o.Ultra1214Cutover, Replacements: o.Replacements}, o.KeyFloor)
		data, _, err := c.callOpen(ctx, req)
		if err != nil {
			if attempt == 0 && castDigest != "" && isCastUnknown(err) {
				c.forgetCast(castDigest)
				continue
			}
			return nil, err
		}
		opened, err := admissionOf(data)
		return opened.Admission, err
	}
	return nil, apierr.ErrUnavailable
}

func (c *Client) callOpen(ctx context.Context, req *http.Request) ([]byte, http.Header, error) {
	t := openTraceOf(ctx)
	if t == nil {
		return c.call(req)
	}
	clock := &upstream.CallClock{}
	t.Bytes = req.ContentLength
	data, header, err := c.call(req.WithContext(clock.Trace(ctx)))
	t.Call = clock.Times()
	t.took(header)
	return data, header, err
}

func (c *Client) OpenSealed(ctx context.Context, o SealedOpening) (SealedAdmission, error) {
	for attempt := range 2 {
		cast, castDigest := c.prepareCast(ctx, o.Cast, true)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/open-sealed", sealedWithPhotos(o))
		if err != nil {
			return SealedAdmission{}, err
		}
		named, size := photosOnWire(o.Photos)
		req.ContentLength = int64(len(o.Body) + size)
		req.Header.Set("Content-Type", seal.ContentType)
		req.Header.Set(headerWire, strconv.Itoa(WireVersion))
		encodeOpeningWire(req.Header, cast, openingWire{CastDigest: castDigest, Launch: o.Launch, Own: o.Own, Writing: o.Writing, KeyCaller: o.KeyCaller, KeySettings: o.KeySettings, CallerHost: o.CallerHost, Country: o.Country, Veil: o.PrivacyVeil, PhalaE2EEV21: o.PhalaE2EEV21, ModelFallbacks: o.ModelFallbacks, UltraPodSettings: o.UltraPodSettings, Ultra1214Cutover: o.Ultra1214Cutover, Replacements: o.Replacements, Reopenable: o.Reopenable, Serves: o.Serves, Photos: named}, o.KeyFloor)
		data, header, err := c.callOpen(ctx, req)
		switch {
		case err != nil:
			if attempt == 0 && castDigest != "" && isCastUnknown(err) {
				c.forgetCast(castDigest)
				continue
			}
			return SealedAdmission{}, err
		case header.Get("Content-Type") == seal.ContentType:
			var rh Handle
			if rawID := header.Get(headerHandle); rawID != "" {
				if id, perr := strconv.ParseUint(rawID, 10, 64); perr == nil {
					rh = Handle{id: id}
				}
			}
			return SealedAdmission{}, SealedRefusal{Reply: data, ReopenHandle: rh}
		}
		return admissionOf(data)
	}
	return SealedAdmission{}, apierr.ErrUnavailable
}

func sealedWithPhotos(o SealedOpening) io.Reader {
	if len(o.Photos) == 0 {
		return bytes.NewReader(o.Body)
	}
	parts := []io.Reader{bytes.NewReader(o.Body)}
	for _, c := range o.Photos {
		parts = append(parts, bytes.NewReader(c.Sealed))
	}
	return io.MultiReader(parts...)
}

func (c *Client) ReopenSealed(ctx context.Context, h Handle, o SealedOpening) (SealedAdmission, error) {
	for attempt := range 2 {
		cast, castDigest := c.prepareCast(ctx, o.Cast, true)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/reopen-sealed", http.NoBody)
		if err != nil {
			return SealedAdmission{}, err
		}
		req.Header.Set(headerHandle, strconv.FormatUint(h.id, 10))
		req.Header.Set(headerWire, strconv.Itoa(WireVersion))
		encodeOpeningWire(req.Header, cast, openingWire{CastDigest: castDigest, Launch: o.Launch, Own: o.Own, Writing: o.Writing, KeyCaller: o.KeyCaller, KeySettings: o.KeySettings, CallerHost: o.CallerHost, Country: o.Country, Veil: o.PrivacyVeil, PhalaE2EEV21: o.PhalaE2EEV21, ModelFallbacks: o.ModelFallbacks, UltraPodSettings: o.UltraPodSettings, Ultra1214Cutover: o.Ultra1214Cutover, Replacements: o.Replacements}, o.KeyFloor)
		data, header, err := c.callOpen(ctx, req)
		switch {
		case err != nil:
			if attempt == 0 && castDigest != "" && isCastUnknown(err) {
				c.forgetCast(castDigest)
				continue
			}
			return SealedAdmission{}, err
		case header.Get("Content-Type") == seal.ContentType:
			var rh Handle
			if rawID := header.Get(headerHandle); rawID != "" {
				if id, perr := strconv.ParseUint(rawID, 10, 64); perr == nil {
					rh = Handle{id: id}
				}
			}
			return SealedAdmission{}, SealedRefusal{Reply: data, ReopenHandle: rh}
		}
		return admissionOf(data)
	}
	return SealedAdmission{}, apierr.ErrUnavailable
}

func (c *Client) Unpinned(ctx context.Context) (Unpinned, error) {
	data, _, err := c.get(ctx, "/unpinned")
	if err != nil {
		return Unpinned{}, err
	}
	var reply Unpinned
	if err := json.Unmarshal(data, &reply); err != nil {
		return Unpinned{}, fmt.Errorf("worker: /unpinned: %w", err)
	}
	return reply, nil
}

func (c *Client) Attestation(ctx context.Context) (Attested, error) {
	data, header, err := c.get(ctx, "/attestation")
	if err != nil {
		return Attested{}, err
	}
	var keyID seal.KeyID
	if err := keyID.UnmarshalText([]byte(header.Get(headerKeyID))); err != nil {
		return Attested{}, fmt.Errorf("worker: /attestation named no key: %w", err)
	}
	var xwing []byte
	if text := header.Get(headerXWingKey); text != "" {
		if xwing, err = base64.StdEncoding.DecodeString(text); err != nil {
			return Attested{}, fmt.Errorf("worker: /attestation's X-Wing key: %w", err)
		}
	}
	var receiptKey *morsereceipt.KeyAttestation
	if pubText, docText := header.Get(headerReceiptKey), header.Get(headerReceiptDoc); pubText != "" && docText != "" {
		pubBytes, err := base64.StdEncoding.DecodeString(pubText)
		if err != nil || (len(pubBytes) != ed25519.PublicKeySize && len(pubBytes) != morsereceipt.MLDSA65PublicKeySize) {
			return Attested{}, fmt.Errorf("worker: /attestation's receipt key is not a valid Ed25519 or ML-DSA-65 key")
		}
		if _, err := base64.StdEncoding.DecodeString(docText); err != nil {
			return Attested{}, fmt.Errorf("worker: /attestation's receipt document: %w", err)
		}
		receiptKey = &morsereceipt.KeyAttestation{
			KeyID:     morsereceipt.KeyID(pubBytes),
			PublicKey: pubText,
			Document:  docText,
		}
	}
	if header.Get(headerTaskKey) == taskKeyPending && header.Get(headerTaskEpoch) == "" {
		return Attested{Document: data, KeyID: keyID, XWingPublicKey: xwing, ReceiptKey: receiptKey}, nil
	}
	var epoch taskseal.Epoch
	if err := epoch.UnmarshalText([]byte(header.Get(headerTaskEpoch))); err != nil {
		return Attested{}, fmt.Errorf("worker: /attestation named no task epoch: %w", err)
	}
	return Attested{Document: data, KeyID: keyID, TaskEpoch: &epoch, XWingPublicKey: xwing, ReceiptKey: receiptKey}, nil
}

func (c *Client) Run(ctx context.Context, h Handle, g Grant, reply http.ResponseWriter) Measured {
	e, err := grantWire(h, g)
	if err != nil {
		return unrunnable(reply)
	}
	return c.relay(ctx, "/run", e, h, reply)
}

func (c *Client) Submit(ctx context.Context, h Handle, g JobGrant, reply http.ResponseWriter, accepted func(media.Submitted)) Measured {
	var once sync.Once
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{Got1xxResponse: func(code int, header textproto.MIMEHeader) error {
		if code == http.StatusEarlyHints {
			once.Do(func() {
				accepted(media.Submitted{VendorID: header.Get(headerVendorID), SealTicket: header.Get(headerSealTicket)})
				c.ack(ctx, h)
			})
		}
		return nil
	}})
	return c.relay(ctx, "/submit", submitRequest{Handle: h, Grant: g}, h, reply)
}

func (c *Client) relay(ctx context.Context, path string, body any, h Handle, reply http.ResponseWriter) Measured {
	resp, err := c.sendWithHeaders(ctx, path, body, outerWire(reply.Header()))
	switch {
	case errors.Is(err, upstream.ErrNotSent):
		return unreached(reply)
	case err != nil:
		panic(http.ErrAbortHandler)
	}
	defer resp.Body.Close()
	if _, announced := resp.Trailer[headerMeasured]; !announced {
		return unrunnable(reply)
	}
	if resp.Header.Get(headerDeferred) != "" {
		_, _ = io.Copy(io.Discard, resp.Body)
	} else if resp.Header.Get(headerDirect) != "" {
		setDirectServed(reply.Header())
		reply.WriteHeader(http.StatusOK)
		_, _ = io.Copy(io.Discard, resp.Body)
	} else {
		header := reply.Header()
		for name, values := range resp.Header {
			if name == "Trailer" || strings.HasPrefix(name, "Worker-") {
				continue
			}
			header[name] = values
		}
		if length := resp.Header.Get(headerContentLength); length != "" {
			header.Set("Content-Length", length)
		}
		if resp.StatusCode >= http.StatusBadRequest {
			if code := resp.Header.Get(headerRefusalCode); code != "" {
				dialect.NoteRefusal(reply, apierr.Error{Status: resp.StatusCode, Code: code})
			}
		}
		reply.WriteHeader(resp.StatusCode)
		copyFlushing(reply, resp.Body)
	}
	m, err := measuredUnsamplingUnknownHealth(resp.Trailer.Get(headerMeasured))
	if err != nil {
		panic(http.ErrAbortHandler)
	}
	if m.Follow != FollowNone {
		m.Counted = c.count(h)
	}
	if m.Lingers {
		m.Late = c.late(h)
	}
	if m.MoreRequests {
		m.LaterRequests = c.laterRequests(h)
	}
	return m
}

// late asks the worker for the tries a run left running, once they have all ended.
func (c *Client) late(h Handle) <-chan Try {
	out := make(chan Try)
	go func() {
		defer close(out)
		ctx, cancel := context.WithTimeout(context.Background(), lateTimeout)
		defer cancel()
		resp, err := c.post(ctx, "/late", handleRequest{Handle: h})
		if err != nil {
			return
		}
		defer resp.Body.Close()
		var tries []wireTry
		if json.NewDecoder(io.LimitReader(resp.Body, maxWireBody)).Decode(&tries) != nil {
			return
		}
		for _, try := range knownTries(tries) {
			out <- try
		}
	}()
	return out
}

func (c *Client) laterRequests(h Handle) <-chan []ProviderRequest {
	out := make(chan []ProviderRequest, 1)
	go func() {
		defer close(out)
		ctx, cancel := context.WithTimeout(context.Background(), lateTimeout)
		defer cancel()
		resp, err := c.post(ctx, requestsPath, handleRequest{Handle: h})
		if err != nil {
			return
		}
		defer resp.Body.Close()
		var requests []ProviderRequest
		if resp.StatusCode == http.StatusOK && json.NewDecoder(io.LimitReader(resp.Body, maxWireBody)).Decode(&requests) == nil {
			out <- requests
		}
	}()
	return out
}

func measuredUnsamplingUnknownHealth(trailer string) (Measured, error) {
	var t struct {
		Measured
		Health     wireObservation
		FailedOver []wireTry
	}
	if err := json.Unmarshal([]byte(trailer), &t); err != nil {
		return Measured{}, err
	}
	m := t.Measured
	var known bool
	if m.Health, known = t.Health.known(); !known {
		m.Health, m.Unsampled = health.Observation{}, true
	}
	if m.PrivacyVeil != nil && m.PrivacyVeil.Failed != VeilOK {
		m.Unsampled = true
	}
	m.FailedOver = knownTries(t.FailedOver)
	return m, nil
}

type wireTry struct {
	Endpoint catalog.EndpointID
	Health   wireObservation
}

func knownTries(wire []wireTry) []Try {
	var tries []Try
	for _, try := range wire {
		if o, known := try.Health.known(); known {
			tries = append(tries, Try{Endpoint: try.Endpoint, Health: o})
		}
	}
	return tries
}

type wireObservation struct {
	health.Observation
	Outcome string
}

func (w wireObservation) known() (health.Observation, bool) {
	o := w.Observation
	return o, o.Outcome.UnmarshalText([]byte(w.Outcome)) == nil
}

func copyFlushing(w http.ResponseWriter, from io.Reader) {
	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	for {
		n, err := from.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				io.Copy(io.Discard, from)
				return
			}
			rc.Flush()
		}
		if err != nil {
			return
		}
	}
}

func (c *Client) ack(ctx context.Context, h Handle) {
	resp, err := c.post(ctx, "/ack", handleRequest{Handle: h})
	if err == nil {
		resp.Body.Close()
	}
}

// The drain marks itself under the lock and a new count checks for it under the lock, because a WaitGroup
// forbids an Add once Wait may be running on a zero count.
func (c *Client) count(h Handle) <-chan Count {
	out := make(chan Count, 1)
	c.mu.Lock()
	if c.draining {
		c.mu.Unlock()
		c.Cut(h, measure.CutByProxy)
		close(out)
		return out
	}
	c.counting[h] = struct{}{}
	c.counts.Add(1)
	c.mu.Unlock()
	go func() {
		defer c.counts.Done()
		defer close(out)
		defer func() {
			c.mu.Lock()
			delete(c.counting, h)
			c.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), OpenedFor)
		defer cancel()
		resp, err := c.post(ctx, "/count", handleRequest{Handle: h})
		if err != nil {
			return
		}
		defer resp.Body.Close()
		var counted Count
		if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, maxWireBody)).Decode(&counted) != nil {
			return
		}
		out <- counted
	}()
	return out
}

func (c *Client) Cut(h Handle, reason measure.Cut) {
	ctx, cancel := context.WithTimeout(context.Background(), cutTimeout)
	defer cancel()
	if resp, err := c.post(ctx, "/cut", cutRequest{Handle: h, Reason: reason}); err == nil {
		resp.Body.Close()
	}
}

func (c *Client) Poll(ctx context.Context, route, vendorID string) (jobs.Poll, error) {
	ctx, cancel := context.WithTimeout(ctx, pollTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	resp, err := c.send(ctx, "/poll", pollRequest{Route: route, VendorID: vendorID, Deadline: deadline})
	if err != nil {
		return jobs.Poll{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		refusal := wireRefusal(resp)
		if status, err := strconv.Atoi(resp.Header.Get(headerVendorStatus)); err == nil {
			return jobs.Poll{}, upstream.Refused{Status: status, Err: refusal}
		}
		return jobs.Poll{}, refusal
	}
	var p jobs.Poll
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxWireBody)).Decode(&p); err != nil {
		return jobs.Poll{}, err
	}
	return p, nil
}

func (c *Client) SealClip(ctx context.Context, route, ticket string) error {
	ctx, cancel := context.WithTimeout(ctx, videoSubmitTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	resp, err := c.send(ctx, "/seal-clip", sealClipRequest{Route: route, Ticket: ticket, Deadline: deadline})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return wireRefusal(resp)
	}
	return nil
}

func (c *Client) Discard(ctx context.Context, route, vendorID string) error {
	ctx, cancel := context.WithTimeout(ctx, pollTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	resp, err := c.send(ctx, "/discard", pollRequest{Route: route, VendorID: vendorID, Deadline: deadline})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusAccepted:
		return media.ErrVideoRunning
	case resp.StatusCode == http.StatusConflict && resp.Header.Get(headerVendorStatus) == strconv.Itoa(http.StatusForbidden):
		return media.ErrPurgeRefused
	case resp.StatusCode >= 400:
		return wireRefusal(resp)
	}
	return nil
}

func (c *Client) CheckCharacter(ctx context.Context, text string) (charactercheck.Scores, error) {
	ctx, cancel := context.WithTimeout(ctx, pollTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	resp, err := c.send(ctx, "/check-character", characterRequest{Text: text, Deadline: deadline})
	if err != nil {
		return charactercheck.Scores{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return charactercheck.Scores{}, wireRefusal(resp)
	}
	return readCharacterScores(resp.Body)
}

// why: a score the reply leaves out would read as 0 and clear the text, so both must be there.
func readCharacterScores(body io.Reader) (charactercheck.Scores, error) {
	var out struct {
		Minor        *float64 `json:"minor"`
		KnownAsChild *float64 `json:"known_as_child"`
	}
	if err := json.NewDecoder(io.LimitReader(body, maxWireBody)).Decode(&out); err != nil {
		return charactercheck.Scores{}, err
	}
	if out.Minor == nil || out.KnownAsChild == nil {
		return charactercheck.Scores{}, errors.New("worker: /check-character answered without both scores")
	}
	return charactercheck.Scores{Minor: *out.Minor, KnownAsChild: *out.KnownAsChild}, nil
}

func (c *Client) Attest(ctx context.Context, v Vendor, nonce string, f Format) (chat.Attestation, error) {
	var att attestationWire
	if err := c.evidence(ctx, "/attest", attestRequest(v, nonce, f), &att); err != nil {
		return chat.Attestation{}, err
	}
	return chat.Attestation{Report: att.Report, BindModel: att.BindModel, GPUVerdicts: att.GPUVerdicts, AMDCollateral: att.AMDCollateral, VendorPins: att.VendorPins}, nil
}

func (c *Client) Receipt(ctx context.Context, v Vendor, id string) (json.RawMessage, error) {
	var receipt json.RawMessage
	err := c.evidence(ctx, "/receipt", evidenceRequest{Vendor: v, ID: id}, &receipt)
	return receipt, err
}

func (c *Client) Session(ctx context.Context, v Vendor, id string) (json.RawMessage, error) {
	var record json.RawMessage
	err := c.evidence(ctx, "/session", evidenceRequest{Vendor: v, ID: id}, &record)
	return record, err
}

func (c *Client) Sessions(ctx context.Context, v Vendor) ([]chat.ListedSession, error) {
	var listed sessionsWire
	err := c.evidence(ctx, "/sessions", evidenceRequest{Vendor: v}, &listed)
	return listed.Sessions, err
}

func (c *Client) evidence(ctx context.Context, path string, req evidenceRequest, into any) error {
	resp, err := c.post(ctx, path, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSealedWire))
	if err != nil {
		return err
	}
	if raw, ok := into.(*json.RawMessage); ok {
		*raw = body
		return nil
	}
	return json.Unmarshal(body, into)
}

// A drain cuts every count the relay is still collecting, so the worker ends each at once, and then collects
// what each had, so a count that finished before the drain still settles its charge.
func (c *Client) Drain() {
	c.mu.Lock()
	c.draining = true
	counting := make([]Handle, 0, len(c.counting))
	for h := range c.counting {
		counting = append(counting, h)
	}
	c.mu.Unlock()
	for _, h := range counting {
		c.Cut(h, measure.CutByProxy)
	}
	c.counts.Wait()
}

func (c *Client) post(ctx context.Context, path string, body any) (*http.Response, error) {
	resp, err := c.send(ctx, path, body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		defer resp.Body.Close()
		return nil, wireRefusal(resp)
	}
	return resp, nil
}

func (c *Client) send(ctx context.Context, path string, body any) (*http.Response, error) {
	return c.sendWithHeaders(ctx, path, body, nil)
}

func (c *Client) sendWithHeaders(ctx context.Context, path string, body any, outer http.Header) (*http.Response, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for name, values := range outer {
		req.Header[http.CanonicalHeaderKey(name)] = values
	}
	return upstream.Do(c.http, req)
}

// maxTaskWire bounds a task endpoint's reply: /task-finish carries a result sealed to each of up to four keys, each
// at most 256 KiB, in base64.
const maxTaskWire = 4 << 20

func (c *Client) TaskAdopt(ctx context.Context, h Handle, rev int64) (TaskAdopted, error) {
	var adopted TaskAdopted
	err := c.task(ctx, taskAdoptPath, taskAdoptRequest{Handle: h, Revision: rev}, &adopted)
	return adopted, err
}

func (c *Client) TaskOpen(ctx context.Context, o TaskOpening) (TaskOpened, error) {
	var opened taskOpenedWire
	if err := c.task(ctx, taskOpenPath, o, &opened); err != nil {
		return TaskOpened{}, err
	}
	step, err := stepOf(opened.taskStepWire)
	if err != nil {
		c.Cut(opened.Run, measure.CutByProxy)
		return TaskOpened{}, err
	}
	return TaskOpened{Run: opened.Run, Step: step}, nil
}

func (c *Client) TaskNext(ctx context.Context, run Handle) (TaskStepped, error) {
	var stepped taskSteppedWire
	if err := c.task(ctx, taskNextPath, taskRunRequest{Run: run}, &stepped); err != nil {
		return TaskStepped{}, err
	}
	if stepped.Done {
		return TaskStepped{Done: true}, nil
	}
	if stepped.Kind == nil {
		return TaskStepped{}, fmt.Errorf("%w: /task-next named no step", apierr.ErrUnavailable)
	}
	step, err := stepOf(taskStepWire{Kind: *stepped.Kind, Admission: stepped.Admission})
	if err != nil {
		c.Cut(run, measure.CutByProxy)
		return TaskStepped{}, err
	}
	return TaskStepped{Step: step}, nil
}

func (c *Client) TaskFinish(ctx context.Context, run Handle) (taskrun.Finished, error) {
	var finished taskrun.Finished
	err := c.task(ctx, taskFinishPath, taskRunRequest{Run: run}, &finished)
	return finished, err
}

func (c *Client) task(ctx context.Context, path string, body, into any) error {
	resp, err := c.send(ctx, path, body)
	if err != nil {
		return fmt.Errorf("%w: %w", apierr.ErrUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return wireRefusal(resp)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxTaskWire)).Decode(into); err != nil {
		return fmt.Errorf("%w: %w", apierr.ErrUnavailable, err)
	}
	return nil
}

func stepOf(w taskStepWire) (TaskStep, error) {
	read, err := admissionOf(w.Admission)
	if err != nil {
		return TaskStep{}, fmt.Errorf("%w: %w", apierr.ErrUnavailable, err)
	}
	return TaskStep{Kind: w.Kind, Admission: read.Admission}, nil
}

var _ Worker = (*Client)(nil)
