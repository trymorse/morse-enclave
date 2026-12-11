package tinfoil

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const (
	// why: Tinfoil's router publishes the model enclaves it verified here (tinfoilsh/confidential-model-router).
	ListPath = "/.well-known/tinfoil-proxy"
	// why: the live list was 60 KB for 22 models on 2026-12-10; a model's enclaves grow the list, not its fields.
	maxList = 4 << 20
	// why: Tinfoil's router names the answering enclave on plain, streamed and enclave error replies, and none on
	// a refusal of its own, such as an unknown model (recorded on dev, 2026-12-10).
	EnclaveHeader = "Tinfoil-Enclave"
)

type Manifest struct {
	Version string
	Models  map[string]Listing
}

type Listing struct {
	Project  string
	Tag      string
	Revision string
	Enclaves map[string]time.Time
}

var errListUnreadable = errors.New("tinfoil: the router's list is unreadable")

type wireManifest struct {
	Version string                 `json:"version"`
	Models  map[string]wireListing `json:"models"`
}

type wireListing struct {
	Project      string                     `json:"project"`
	Tag          string                     `json:"tag"`
	Revision     string                     `json:"revision"`
	Enclaves     map[string]json.RawMessage `json:"enclaves"`
	Verification struct {
		Hosts map[string]struct {
			LastSuccess time.Time `json:"last_success"`
			ExpiresAt   time.Time `json:"expires_at"`
		} `json:"hosts"`
	} `json:"verification"`
}

func ParseManifest(raw []byte) (Manifest, error) {
	var w wireManifest
	if err := json.Unmarshal(raw, &w); err != nil {
		return Manifest{}, fmt.Errorf("%w: %w", errListUnreadable, err)
	}
	if w.Version == "" || w.Models == nil {
		return Manifest{}, fmt.Errorf("%w: it names no version or no models", errListUnreadable)
	}
	m := Manifest{Version: w.Version, Models: make(map[string]Listing, len(w.Models))}
	for model, l := range w.Models {
		enclaves := map[string]time.Time{}
		for host := range l.Enclaves {
			v, ok := l.Verification.Hosts[host]
			if ok && !v.LastSuccess.IsZero() && !v.ExpiresAt.IsZero() {
				enclaves[host] = v.ExpiresAt
			}
		}
		m.Models[model] = Listing{Project: l.Project, Tag: l.Tag, Revision: l.Revision, Enclaves: enclaves}
	}
	return m, nil
}

type Admission int

const (
	Admitted Admission = iota
	Unread
	Unpinned
	ModelMissing
	ProjectChanged
	NoEnclave
	AllExpired
)

func (a Admission) String() string {
	switch a {
	case Admitted:
		return "admitted"
	case Unread:
		return "unread"
	case Unpinned:
		return "unpinned"
	case ModelMissing:
		return "model_missing"
	case ProjectChanged:
		return "project_changed"
	case NoEnclave:
		return "no_enclave"
	case AllExpired:
		return "all_expired"
	}
	return fmt.Sprintf("admission(%d)", int(a))
}

func (m Manifest) Admit(model, project string, now time.Time) Admission {
	l, ok := m.Models[model]
	switch {
	case !ok:
		return ModelMissing
	case l.Project != project:
		return ProjectChanged
	case len(l.Enclaves) == 0:
		return NoEnclave
	case l.Live(now) == 0:
		return AllExpired
	}
	return Admitted
}

func (l Listing) Live(now time.Time) int {
	n := 0
	for _, expires := range l.Enclaves {
		if now.Before(expires) {
			n++
		}
	}
	return n
}

func (l Listing) Lists(enclave string, now time.Time) bool {
	expires, ok := l.Enclaves[enclave]
	return ok && now.Before(expires)
}
