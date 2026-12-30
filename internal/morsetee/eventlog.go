package morsetee

import (
	"crypto/rand"
	"slices"
	"sync"
	"time"
)

const MaxBufferedEvents = 512

type RecordedEvent struct {
	Seq          uint64    `json:"seq"`
	HostID       string    `json:"host_id"`
	EventKind    EventKind `json:"event_kind"`
	BootKey      string    `json:"boot_key,omitempty"`
	PreviousKey  string    `json:"previous_key,omitempty"`
	HealthyCount int       `json:"healthy_count"`
	At           time.Time `json:"at"`
}

type EventBatch struct {
	Epoch  string          `json:"epoch"`
	Events []RecordedEvent `json:"events"`
}

type EventLog struct {
	mu      sync.Mutex
	epoch   string
	cap     int
	nextSeq uint64
	events  []RecordedEvent
}

func NewEventLog(capacity int) *EventLog {
	if capacity <= 0 {
		capacity = MaxBufferedEvents
	}
	return &EventLog{
		epoch:   rand.Text(),
		cap:     capacity,
		nextSeq: 1,
	}
}

func (l *EventLog) Record(ev Event) {
	if l == nil || ev.HostID == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	at := ev.At
	if at.IsZero() {
		at = time.Now().UTC()
	}
	l.events = append(l.events, RecordedEvent{
		Seq:          l.nextSeq,
		HostID:       ev.HostID,
		EventKind:    ev.Kind,
		BootKey:      ev.BootKey,
		PreviousKey:  ev.PreviousKey,
		HealthyCount: max(ev.HealthyCount, 0),
		At:           at.UTC(),
	})
	l.nextSeq++
	if len(l.events) > l.cap {
		l.events = slices.Clone(l.events[len(l.events)-l.cap:])
	}
}

// why: trimming only when the caller names this log's epoch prevents an older ack from dropping
// sequence 1..N after a worker restart while preserving exact-once delivery across DB write retries.
func (l *EventLog) Take(epoch string, ack uint64) EventBatch {
	if l == nil {
		return EventBatch{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if epoch == l.epoch && ack > 0 {
		drop := 0
		for drop < len(l.events) && l.events[drop].Seq <= ack {
			drop++
		}
		if drop > 0 {
			l.events = slices.Clone(l.events[drop:])
		}
	}
	events := make([]RecordedEvent, len(l.events))
	copy(events, l.events)
	return EventBatch{
		Epoch:  l.epoch,
		Events: events,
	}
}
