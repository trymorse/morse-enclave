package door

import (
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/worker"
)

const maxDoorRefusalSeries = 1024

type doorRefusal struct {
	hour   time.Time
	host   string
	status int
	code   string
}

type ownRefusals struct {
	mu     sync.Mutex
	until  time.Time
	counts map[doorRefusal]int64
}

func (s *Server) countRefusal(r *http.Request, e apierr.Error) {
	t := &s.refusals
	t.mu.Lock()
	defer t.mu.Unlock()
	now := s.now()
	if !now.Before(t.until) {
		return
	}
	k := doorRefusal{hour: now.UTC().Truncate(time.Hour), host: s.door.hostOf(r), status: e.Status, code: e.Code}
	if t.counts == nil {
		t.counts = make(map[doorRefusal]int64)
	}
	if n, known := t.counts[k]; known || len(t.counts) < maxDoorRefusalSeries {
		t.counts[k] = n + 1
	}
}

func (s *Server) RegisterPrivateRefusals(mux *http.ServeMux) {
	mux.HandleFunc("POST "+worker.DoorRefusalsPath, s.serveRefusals)
}

func (s *Server) serveRefusals(w http.ResponseWriter, r *http.Request) {
	var enabled *bool
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8))
	if err != nil || json.Unmarshal(body, &enabled) != nil || enabled == nil {
		apierr.WriteError(w, apierr.ErrInvalidBody)
		return
	}
	rows := s.takeRefusals(*enabled)
	if len(rows) == 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, rows)
}

func (s *Server) takeRefusals(enabled bool) []worker.DoorRefusalCount {
	t := &s.refusals
	t.mu.Lock()
	defer t.mu.Unlock()
	now := s.now()
	counts := t.counts
	t.counts = nil
	if !enabled {
		t.until = time.Time{}
		return nil
	}
	// why: a poller that restarts with the switch off cannot send a disable message.
	active := now.Before(t.until)
	t.until = now.Add(2 * worker.DoorRefusalPollEvery)
	if !active {
		return nil
	}
	rows := make([]worker.DoorRefusalCount, 0, len(counts))
	for key, n := range counts {
		rows = append(rows, worker.DoorRefusalCount{Hour: key.hour, Host: key.host, Status: key.status, Code: key.code, Count: n})
	}
	return rows
}
