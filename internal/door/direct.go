package door

import (
	"bytes"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"morse/backend/internal/billing/measure"
	"morse/backend/internal/clip"
	"morse/backend/internal/seal"
	"morse/backend/internal/upstream"
	"morse/backend/internal/worker"
)

func (s *Server) SetDirectHandoff(on bool) { s.directOn.Store(on) }

func (s *Server) useDirect() bool {
	return s.worker != nil && s.directOn.Load()
}

// why: the relay names both switches on each sealed reply to the door, so the reply that turns direct on also names
// the 2.1 the relay holds a key's chat to, and the door's first direct chat opens under it.
func (s *Server) heardSwitches(h http.Header) {
	storeSwitch(&s.directOn, h.Get(seal.DoorDirect))
	storeSwitch(&s.v21On, h.Get(seal.DoorPhalaV21))
	// why: a relay from before Door-Key-Settings or Door-Ultra-Pod-Settings takes an opening with them as covering the
	// caller, so a sealed reply naming Door-Direct without a header turns opening with it off.
	if h.Get(seal.DoorDirect) != "" {
		s.settings.Store(h.Get(seal.DoorKeySettings) == "on")
		s.podSettings.Store(h.Get(seal.DoorUltraPodSettings) == "on")
		s.ultra1214Cutover.Store(h.Get(seal.DoorUltra1214Cutover) == "on")
	}
}

func storeSwitch(to *atomic.Bool, v string) {
	switch v {
	case "on":
		to.Store(true)
	case "off":
		to.Store(false)
	}
}

func isKeyBearer(h http.Header) bool {
	scheme, token, ok := strings.Cut(h.Get("Authorization"), " ")
	return ok && strings.EqualFold(scheme, "Bearer") && strings.HasPrefix(strings.TrimSpace(token), keyScheme)
}

func (s *Server) cutDirectWith(sink *worker.DirectSink, admitted worker.SealedAdmission, openErr error, reason measure.Cut) {
	if sink != nil {
		if h := sink.Handle(); h != (worker.Handle{}) {
			s.worker.Cut(h, reason)
			return
		}
	}
	if openErr == nil && admitted.Admission != nil {
		s.worker.Cut(admitted.Handle(), reason)
		return
	}
	if refused, ok := errors.AsType[worker.DoorRefusal](openErr); ok && refused.ReopenHandle != (worker.Handle{}) {
		s.worker.Cut(refused.ReopenHandle, reason)
	}
}

func (s *Server) passDirect(w http.ResponseWriter, r *http.Request, pattern string, rt route, client netip.Addr, inner seal.Inner) (fallback bool) {
	var head seal.Head
	if rt.veil {
		s.veil(&head, r, inner.Body())
	}
	sink := worker.NewDirectSink(w, s.limits.replyStall)
	defer sink.Close()

	body := inner.Body()
	began, cpu := time.Now(), worker.CPUClock()
	admitted, opened, openErr := s.worker.OpenDoor(r.Context(), worker.DoorOpening{
		Method:           r.Method,
		Path:             r.URL.Path,
		Query:            r.URL.RawQuery,
		Header:           r.Header,
		Body:             body,
		CallerHost:       s.door.hostOf(r),
		VeilHead:         head.PrivacyVeil,
		VeilPartition:    head.PrivacyVeilPartition,
		ClipKey:          r.Header.Get(clip.KeyHeader),
		PhalaE2EEV21:     s.v21On.Load(),
		KeySettings:      s.settings.Load(),
		UltraPodSettings: s.podSettings.Load(),
		Ultra1214Cutover: s.ultra1214Cutover.Load(),
	}, sink)
	took := worker.DoorOpenTook{CPU: cpu(), Work: time.Since(began), Bytes: int64(len(body))}

	handoff, err := worker.MarshalDoorHandoff(admitted, opened, openErr, took)
	if err != nil {
		s.cutDirectWith(sink, admitted, openErr, measure.CutByProxy)
		return true
	}
	req, err := http.NewRequestWithContext(r.Context(), sealedMethod, s.relay+sealedPath, bytes.NewReader(handoff))
	if err != nil {
		s.cutDirectWith(sink, admitted, openErr, measure.CutByProxy)
		s.refuseOwn(w, r, errRelayUnreachable)
		return false
	}
	req.ContentLength = int64(len(handoff))
	req.Header = outerHeader(r.Header, rt, client, s.door.hostOf(r))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(seal.DoorHandoff, "1")

	resp, err := upstream.Do(s.client, req)
	if err != nil {
		// why: a client disconnect must cut with CutByClient so token counting continues and streamed tokens are billed.
		reason := measure.CutByProxy
		if r.Context().Err() != nil {
			reason = measure.CutByClient
		}
		s.cutDirectWith(sink, admitted, openErr, reason)
		wrote, _, _ := sink.State()
		if r.Context().Err() != nil || wrote {
			panic(http.ErrAbortHandler)
		}
		if errors.Is(err, upstream.ErrUnreachable) {
			s.reports.RelayFailed(pattern, RelayUnreachable)
		}
		s.refuseOwn(w, r, errRelayUnreachable)
		return false
	}
	defer resp.Body.Close()
	s.heardSwitches(resp.Header)

	if resp.StatusCode == http.StatusConflict && resp.Header.Get(seal.DoorDirect) == "off" {
		s.cutDirectWith(sink, admitted, openErr, measure.CutByProxy)
		return true
	}
	if resp.Header.Get(seal.DoorDirectServed) == "1" {
		wrote, completed, _ := sink.State()
		if !wrote {
			s.cutDirectWith(sink, admitted, openErr, measure.CutByProxy)
			s.reports.RelayFailed(pattern, ReplyUnsealed)
			s.refuseOwn(w, r, errReplyUnsealed)
			return false
		}
		if !completed && r.Context().Err() == nil {
			s.reports.RelayFailed(pattern, ReplyCut)
			panic(http.ErrAbortHandler)
		}
		return false
	}
	s.cutDirectWith(sink, admitted, openErr, measure.CutByProxy)
	if resp.StatusCode < http.StatusBadRequest {
		s.reports.RelayFailed(pattern, ReplyUnsealed)
		s.refuseOwn(w, r, errReplyUnsealed)
		return false
	}
	s.answer(w, r, resp, nil, pattern)
	return false
}
