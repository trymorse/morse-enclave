package worker

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/chat"
	"morse/backend/internal/dialect"
)

type eventStream struct {
	w     *replyWriter
	rc    *http.ResponseController
	mu    sync.Mutex
	err   error
	reset chan struct{}
}

func (s *eventStream) start() {
	if s.w.phase() != unclaimed {
		return
	}
	s.w.Header().Set("Content-Type", eventStreamType)
	setEventStreamHeaders(s.w.Header())
	s.w.WriteHeader(http.StatusOK)
}

func setEventStreamHeaders(h http.Header) {
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Accel-Buffering", "no")
}

func (s *eventStream) events(events []dialect.Event) error {
	if len(events) == 0 {
		return nil
	}
	return s.write(func(w io.Writer) error {
		for _, e := range events {
			data := e.Data
			if !e.Unpadded {
				data = padObject(data, filler())
			}
			if err := writeEvent(w, e.Name, data); err != nil {
				return err
			}
		}
		return nil
	})
}

func commentOf(text string) func(io.Writer) error {
	return func(w io.Writer) error {
		_, err := io.WriteString(w, ": "+text+"\n\n")
		return err
	}
}

func (s *eventStream) write(to func(io.Writer) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeLocked(to)
}

func (s *eventStream) writeLocked(to func(io.Writer) error) error {
	if s.err != nil {
		return s.err
	}
	s.start()
	s.err = to(s.w)
	err := s.flush()
	if err == nil && s.reset != nil {
		select {
		case s.reset <- struct{}{}:
		default:
		}
	}
	return err
}

// Cloudflare cuts a response that sends nothing for 100 seconds.
const keepalive = 15 * time.Second

const eventStreamType = "text/event-stream"

func (s *eventStream) keepAlive(ctx context.Context, every time.Duration) (stop func()) {
	if every <= 0 {
		return func() {}
	}
	done := make(chan struct{})
	stopped := make(chan struct{})
	reset := make(chan struct{}, 1)
	s.mu.Lock()
	s.reset = reset
	s.mu.Unlock()
	go func() {
		defer close(stopped)
		timer := time.NewTimer(every)
		defer timer.Stop()
		for {
			select {
			case <-reset:
				timer.Reset(every)
			case <-timer.C:
				s.mu.Lock()
				if s.w.phase().holdsTheReply() {
					s.writeKeepaliveLocked()
				}
				s.mu.Unlock()
				timer.Reset(every)
			case <-done:
				return
			case <-ctx.Done():
				return
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(done)
			<-stopped
			s.mu.Lock()
			s.reset = nil
			s.mu.Unlock()
		})
	}
}

func (s *eventStream) writeKeepaliveLocked() {
	if s.err != nil {
		return
	}
	s.err = commentOf("keepalive")(s.w)
	_ = s.flush()
}

func (s *eventStream) flush() error {
	if s.err == nil {
		s.err = s.rc.Flush()
	}
	return s.err
}

func writeEvent(w io.Writer, name string, data []byte) error {
	if name != "" {
		if _, err := io.WriteString(w, "event: "+name+"\n"); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(w, "data: "); err != nil {
		return err
	}
	if _, err := w.Write(data); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n\n")
	return err
}

const (
	coalesceWindow   = 60 * time.Millisecond
	coalesceMaxBytes = 512
)

type deltaField uint8

const (
	deltaNone deltaField = iota
	deltaContent
	deltaReasoningContent
	deltaReasoning
)

func (f deltaField) jsonKey() string {
	switch f {
	case deltaContent:
		return "content"
	case deltaReasoningContent:
		return "reasoning_content"
	case deltaReasoning:
		return "reasoning"
	case deltaNone:
		return ""
	default:
		panic("worker: unknown delta field")
	}
}

func (f deltaField) isReasoning() bool {
	switch f {
	case deltaReasoningContent, deltaReasoning:
		return true
	case deltaContent, deltaNone:
		return false
	default:
		panic("worker: unknown delta field")
	}
}

type envelopeKey struct {
	id, object, created, model, fingerprint, serviceTier, usageNull string
	choiceIndex                                                     int
	role                                                            string
}

type parsedDelta struct {
	chunk  chat.Chunk
	env    envelopeKey
	field  deltaField
	text   string
	top    map[string]json.RawMessage
	choice map[string]json.RawMessage
	delta  map[string]json.RawMessage
}

type chunkAccount struct {
	billed     chat.Delta
	counts     bool
	finish     chat.Finish
	answers    bool
	unreadable bool
	toolCalled bool
	toolChunk  chat.Chunk
	at         time.Time
}

type pendingBatch struct {
	first    parsedDelta
	merged   bool
	text     strings.Builder
	deadline time.Time
	accounts []chunkAccount
}

func (p *pendingBatch) build() chat.Chunk {
	if !p.merged {
		return p.first.chunk
	}
	delete(p.first.top, "obfuscation")
	delete(p.first.top, "p")
	p.first.delta[p.first.field.jsonKey()] = marshalText(p.text.String())
	p.first.choice["delta"], _ = json.Marshal(p.first.delta)
	p.first.top["choices"], _ = json.Marshal([]map[string]json.RawMessage{p.first.choice})
	out, _ := json.Marshal(p.first.top)
	return chat.NewChunk(out)
}

type sseBatcher struct {
	mu               sync.Mutex
	pending          *pendingBatch
	window           time.Duration
	maxBytes         int
	wake             chan struct{}
	flushedAny       bool
	flushedContent   bool
	flushedReasoning bool
	lastRole         string
}

type sseWriter struct {
	eventStream
	encoder     dialect.Encoder
	batch       sseBatcher
	delivered   int
	visible     int
	shown       bool
	sent        bool
	answered    bool
	unreadable  bool
	finish      chat.Finish
	calls       chat.ToolCalls
	transcript  *chat.Transcript
	clock       *thinkingClock
	veil        *replyVeil
	firstAnswer time.Time
	price       *keyBill
	holdUsage   bool
	heldUsage   *chat.Chunk

	excludesReasoning bool
}

func (s *sseWriter) startCoalescer(ctx context.Context) func() {
	s.batch.mu.Lock()
	s.batch.window = coalesceWindow
	s.batch.maxBytes = coalesceMaxBytes
	wake := make(chan struct{}, 1)
	done := make(chan struct{})
	stopped := make(chan struct{})
	s.batch.wake = wake
	s.batch.mu.Unlock()
	go s.runCoalescer(ctx, wake, done, stopped)
	var once sync.Once
	return func() {
		once.Do(func() {
			close(done)
			<-stopped
			s.batch.mu.Lock()
			s.batch.wake = nil
			s.batch.mu.Unlock()
		})
	}
}

func (s *sseWriter) runCoalescer(ctx context.Context, wake, done, stopped chan struct{}) {
	defer close(stopped)
	var timer *time.Timer
	var timerC <-chan time.Time
	stopTimer := func() {
		if timer != nil {
			timer.Stop()
			timer = nil
			timerC = nil
		}
	}
	defer stopTimer()
	arm := func() {
		stopTimer()
		wait, ok := s.pendingWait()
		if !ok {
			return
		}
		if wait <= 0 {
			_ = s.flushPendingDue()
			wait, ok = s.pendingWait()
			if !ok {
				return
			}
		}
		timer = time.NewTimer(wait)
		timerC = timer.C
	}
	for {
		select {
		case <-wake:
			arm()
		case <-timerC:
			timer = nil
			timerC = nil
			_ = s.flushPendingDue()
			arm()
		case <-done:
			return
		case <-ctx.Done():
			return
		}
	}
}

func (s *sseWriter) pendingWait() (time.Duration, bool) {
	s.batch.mu.Lock()
	defer s.batch.mu.Unlock()
	if s.batch.pending == nil {
		return 0, false
	}
	return time.Until(s.batch.pending.deadline), true
}

func (s *sseWriter) flushPendingDue() error {
	s.batch.mu.Lock()
	defer s.batch.mu.Unlock()
	if s.batch.pending == nil || time.Until(s.batch.pending.deadline) > 0 {
		return nil
	}
	return s.flushPendingLocked()
}

func (s *sseWriter) flushPending() error {
	s.batch.mu.Lock()
	defer s.batch.mu.Unlock()
	return s.flushPendingLocked()
}

func (s *sseWriter) flushPendingLocked() error {
	if s.batch.pending == nil {
		return nil
	}
	pending := s.batch.pending
	s.batch.pending = nil
	err := s.events(s.encoder.Chunk(pending.build()))
	if err == nil {
		for _, acc := range pending.accounts {
			s.commitAccountLocked(acc)
		}
	}
	return err
}

func (s *sseWriter) commitAccountLocked(acc chunkAccount) {
	if acc.counts {
		s.delivered++
	}
	s.visible += acc.billed.VisibleBytes()
	s.finish = cmp.Or(acc.finish, s.finish)
	s.shown = s.shown || acc.billed.Shown()
	s.sent = s.sent || acc.billed.Delivered()
	if !s.answered && acc.answers {
		s.firstAnswer = acc.at
	}
	s.answered = s.answered || acc.answers
	s.unreadable = s.unreadable || acc.unreadable
	s.transcript.Add(acc.billed)
	if acc.toolCalled {
		s.calls.Add(acc.toolChunk)
	}
}

func (s *sseWriter) emit(c chat.Chunk) error {
	d := c.Delta()
	s.clock.observe(d)
	billed, counts := s.clock.billed(d)
	acc := chunkAccount{
		billed:     billed,
		counts:     counts,
		finish:     d.Finish,
		answers:    d.Answers(),
		unreadable: d.Unreadable,
		toolCalled: d.ToolCalled,
		at:         time.Now(),
	}
	s.batch.mu.Lock()
	defer s.batch.mu.Unlock()
	if err := s.flushForUnansweredLocked(acc); err != nil {
		return err
	}
	finish, sent := cmp.Or(acc.finish, s.finish), s.sent || acc.billed.Delivered()
	if unanswered(finish, sent) {
		c = c.MarkUnanswered()
	}
	c = s.veil.chunk(c)
	if s.excludesReasoning {
		c = c.WithoutReasoning()
	}
	acc.toolChunk = c
	return s.emitChunkLocked(c, s.veil.holding(), acc)
}

func (s *sseWriter) flushForUnansweredLocked(acc chunkAccount) error {
	if acc.finish == chat.FinishLength && s.batch.pending != nil {
		return s.flushPendingLocked()
	}
	return nil
}

func (s *sseWriter) emitChunkLocked(c chat.Chunk, veilHolding bool, acc chunkAccount) error {
	if s.batch.window <= 0 {
		err := s.events(s.encoder.Chunk(c))
		if err == nil {
			s.commitAccountLocked(acc)
		}
		return err
	}
	p, ok := parseCoalescable(c)
	if !ok || veilHolding {
		if role := chunkRole(c); role != "" {
			s.batch.lastRole = role
		}
		return s.emitImmediateLocked(c, deltaNone, acc)
	}
	roleChanged := p.env.role != "" && p.env.role != s.batch.lastRole
	if p.env.role != "" {
		s.batch.lastRole = p.env.role
	}
	if roleChanged || s.mustFlushFirstLocked(p.field) {
		return s.emitImmediateLocked(c, p.field, acc)
	}
	return s.bufferDeltaLocked(p, acc)
}

func (s *sseWriter) mustFlushFirstLocked(field deltaField) bool {
	if !s.batch.flushedAny {
		return true
	}
	if field.isReasoning() {
		return !s.batch.flushedReasoning
	}
	return !s.batch.flushedContent
}

func (s *sseWriter) markFlushedLocked(field deltaField) {
	s.batch.flushedAny = true
	switch field {
	case deltaContent:
		s.batch.flushedContent = true
	case deltaReasoningContent, deltaReasoning:
		s.batch.flushedReasoning = true
	case deltaNone:
	}
}

func (s *sseWriter) emitImmediateLocked(c chat.Chunk, field deltaField, acc chunkAccount) error {
	if err := s.flushPendingLocked(); err != nil {
		return err
	}
	s.markFlushedLocked(field)
	err := s.events(s.encoder.Chunk(c))
	if err == nil {
		s.commitAccountLocked(acc)
	}
	return err
}

func (s *sseWriter) bufferDeltaLocked(p parsedDelta, acc chunkAccount) error {
	if err := s.streamErr(); err != nil {
		return err
	}
	capBytes := cmp.Or(s.batch.maxBytes, coalesceMaxBytes)
	if cur := s.batch.pending; cur != nil {
		if cur.canMerge(p, capBytes) {
			return s.appendPendingLocked(cur, p.text, acc, capBytes)
		}
		if err := s.flushPendingLocked(); err != nil {
			return err
		}
	}
	if len(p.text) >= capBytes {
		return s.emitImmediateLocked(p.chunk, p.field, acc)
	}
	next := &pendingBatch{first: p, deadline: time.Now().Add(s.batch.window), accounts: []chunkAccount{acc}}
	next.text.WriteString(p.text)
	s.batch.pending = next
	s.signalWakeLocked()
	return nil
}

func (p *pendingBatch) canMerge(next parsedDelta, capBytes int) bool {
	return p.first.field == next.field && p.first.env == next.env && p.text.Len()+len(next.text) <= capBytes
}

func (s *sseWriter) appendPendingLocked(cur *pendingBatch, text string, acc chunkAccount, capBytes int) error {
	cur.text.WriteString(text)
	cur.merged = true
	cur.accounts = append(cur.accounts, acc)
	if cur.text.Len() >= capBytes {
		return s.flushPendingLocked()
	}
	return nil
}

func (s *sseWriter) signalWakeLocked() {
	if s.batch.wake == nil {
		return
	}
	select {
	case s.batch.wake <- struct{}{}:
	default:
	}
}

func (s *sseWriter) streamErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func isNullOrEmptyString(raw json.RawMessage) bool {
	if isJSONNull(raw) {
		return true
	}
	var s string
	return json.Unmarshal(raw, &s) == nil && s == ""
}

func isNullOrEmptyArray(raw json.RawMessage) bool {
	if isJSONNull(raw) {
		return true
	}
	var items []json.RawMessage
	return json.Unmarshal(raw, &items) == nil && len(items) == 0
}

func parseCoalescable(c chat.Chunk) (parsedDelta, bool) {
	var top map[string]json.RawMessage
	if json.Unmarshal(chunkBytes(c), &top) != nil {
		return parsedDelta{}, false
	}
	env, ok := parseTopEnvelope(top)
	if !ok {
		return parsedDelta{}, false
	}
	choice, idx, ok := parseSingleChoice(top["choices"])
	if !ok {
		return parsedDelta{}, false
	}
	env.choiceIndex = idx
	delta, field, text, role, ok := parseDeltaFields(choice["delta"])
	if !ok {
		return parsedDelta{}, false
	}
	env.role = role
	return parsedDelta{chunk: c, env: env, field: field, text: text, top: top, choice: choice, delta: delta}, true
}

func parseTopEnvelope(top map[string]json.RawMessage) (envelopeKey, bool) {
	var env envelopeKey
	var hasChoices bool
	for k, raw := range top {
		trimmed := string(bytes.TrimSpace(raw))
		switch k {
		case "choices":
			hasChoices = true
		case "id":
			env.id = trimmed
		case "object":
			env.object = trimmed
		case "created":
			env.created = trimmed
		case "model":
			env.model = trimmed
		case "system_fingerprint":
			env.fingerprint = trimmed
		case "service_tier":
			env.serviceTier = trimmed
		case "usage":
			if !isJSONNull(raw) {
				return envelopeKey{}, false
			}
			env.usageNull = trimmed
		case "obfuscation", "p":
		default:
			return envelopeKey{}, false
		}
	}
	return env, hasChoices
}

func parseSingleChoice(raw json.RawMessage) (map[string]json.RawMessage, int, bool) {
	var choices []map[string]json.RawMessage
	if json.Unmarshal(raw, &choices) != nil || len(choices) != 1 {
		return nil, 0, false
	}
	choice := choices[0]
	var index int
	var hasDelta bool
	for k, v := range choice {
		switch k {
		case "index":
			if json.Unmarshal(v, &index) != nil {
				return nil, 0, false
			}
		case "delta":
			hasDelta = true
		case "finish_reason":
			if !isNullOrEmptyString(v) {
				return nil, 0, false
			}
		case "logprobs":
			if !isJSONNull(v) {
				return nil, 0, false
			}
		default:
			return nil, 0, false
		}
	}
	return choice, index, hasDelta
}

func parseDeltaFields(raw json.RawMessage) (map[string]json.RawMessage, deltaField, string, string, bool) {
	var delta map[string]json.RawMessage
	if json.Unmarshal(raw, &delta) != nil || delta == nil {
		return nil, deltaNone, "", "", false
	}
	var field deltaField
	var text, role string
	for k, v := range delta {
		if !applyDeltaEntry(k, v, &field, &text, &role) {
			return nil, deltaNone, "", "", false
		}
	}
	return delta, field, text, role, field != deltaNone
}

func applyDeltaEntry(k string, v json.RawMessage, field *deltaField, text, role *string) bool {
	if f, s, handled, ok := parseDeltaTextField(k, v); handled {
		if !ok || (f != deltaNone && *field != deltaNone) {
			return false
		}
		if f != deltaNone {
			*field, *text = f, s
		}
		return true
	}
	r, ok := parseAuxDeltaField(k, v)
	if !ok {
		return false
	}
	if r != "" {
		*role = r
	}
	return true
}

func parseDeltaTextField(k string, v json.RawMessage) (deltaField, string, bool, bool) {
	f := fieldForKey(k)
	if f == deltaNone {
		return deltaNone, "", false, false
	}
	if isJSONNull(v) {
		return deltaNone, "", true, true
	}
	var s string
	if json.Unmarshal(v, &s) != nil {
		return deltaNone, "", true, false
	}
	if s == "" {
		return deltaNone, "", true, true
	}
	return f, s, true, true
}

func parseAuxDeltaField(k string, v json.RawMessage) (string, bool) {
	switch k {
	case "role":
		if isJSONNull(v) {
			return "", true
		}
		var role string
		return role, json.Unmarshal(v, &role) == nil
	case "tool_calls":
		return "", isNullOrEmptyArray(v)
	case "function_call", "audio":
		return "", isJSONNull(v)
	case "refusal":
		return "", isNullOrEmptyString(v)
	default:
		return "", false
	}
}

func fieldForKey(k string) deltaField {
	switch k {
	case "content":
		return deltaContent
	case "reasoning_content":
		return deltaReasoningContent
	case "reasoning":
		return deltaReasoning
	default:
		return deltaNone
	}
}

func chunkRole(c chat.Chunk) string {
	var view struct {
		Choices []struct {
			Delta *struct {
				Role string `json:"role"`
			} `json:"delta"`
		} `json:"choices"`
	}
	if json.Unmarshal(chunkBytes(c), &view) != nil || len(view.Choices) != 1 || view.Choices[0].Delta == nil {
		return ""
	}
	return view.Choices[0].Delta.Role
}

func unanswered(finish chat.Finish, delivered bool) bool {
	return finish == chat.FinishLength && !delivered
}

var errEmptyReply = errors.New("worker: the stream ended having shown nothing")

func (s *sseWriter) finishAndSent() (chat.Finish, bool) {
	s.batch.mu.Lock()
	defer s.batch.mu.Unlock()
	return s.finish, s.sent
}

func (s *sseWriter) empty() bool {
	s.batch.mu.Lock()
	defer s.batch.mu.Unlock()
	return !s.shown && s.finish != chat.FinishLength && s.finish != chat.FinishContentFilter
}

const (
	MinFiller      = 16
	MaxFiller      = 64
	fillerAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
)

func filler() string {
	b := make([]byte, MinFiller+rand.IntN(MaxFiller-MinFiller+1))
	for i := range b {
		b[i] = fillerAlphabet[rand.IntN(len(fillerAlphabet))]
	}
	return string(b)
}

func padObject(object []byte, filler string) []byte {
	body := bytes.TrimRight(object, " \t\r\n")
	if !bytes.HasSuffix(body, []byte("}")) {
		return object
	}
	if !json.Valid(object) || hasPadding(object) {
		return object
	}
	value, _ := json.Marshal(filler)
	open := body[:len(body)-1]
	padded := make([]byte, 0, len(object)+len(value)+len(`,"obfuscation":`))
	padded = append(padded, open...)
	if !bytes.HasSuffix(bytes.TrimRight(open, " \t\r\n"), []byte("{")) {
		padded = append(padded, ',')
	}
	padded = append(padded, `"obfuscation":`...)
	padded = append(padded, value...)
	padded = append(padded, '}')
	padded = append(padded, object[len(body):]...)
	return padded
}

var paddingKeys = []string{`"obfuscation"`, `"p"`}

// Only a chunk relayed in its upstream envelope can already carry padding, so a byte scan for the
// quoted keys spares the proxy's own chunks the parse into a map.
func hasPadding(object []byte) bool {
	if !slices.ContainsFunc(paddingKeys, func(key string) bool { return bytes.Contains(object, []byte(key)) }) {
		return false
	}
	var topLevel map[string]json.RawMessage
	if json.Unmarshal(object, &topLevel) != nil {
		return true
	}
	return slices.ContainsFunc(paddingKeys, func(key string) bool {
		_, ok := topLevel[key[1:len(key)-1]]
		return ok
	})
}

// closeVeil writes, before the stream ends, any text the Veil still holds back and the report.
func (s *sseWriter) closeVeil() {
	_ = s.flushPending()
	for _, c := range s.veil.closing() {
		s.events(s.encoder.Chunk(c))
	}
}

func (s *sseWriter) done(usage chat.Usage) {
	_ = s.flushPending()
	finish, sent := s.finishAndSent()
	_ = s.events(s.encoder.End(usage, s.price.amount(usage, unanswered(finish, sent))))
}

func (s *sseWriter) errorEvent() {
	_ = s.flushPending()
	s.events(s.encoder.Failed(apierr.ErrUpstream))
}
