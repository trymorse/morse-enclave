// why: an Ultra pod joins, is replaced or leaves with no release: the worker and every proxy take a pod list only from
// a statement verified offline under the pinned signer, signed within the age limit and newer than the active one.
//
// why: a slot's own base_url is a reserved placeholder no resolver answers, so an empty slot is never dialled; the
// first pod stays in origins.json and is no slot, so a list can neither move nor remove it.
package podpins

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"morse/backend/internal/baseurl"
	"morse/backend/internal/catalog"
	"morse/backend/internal/strictjson"
)

type State string

const (
	Serving State = "serving"
	// why: a draining pod takes no new call, so its streams finish before the list forgets it.
	Draining State = "draining"
	Empty    State = "empty"
	// why: no list signs this; Current gives it to a pod whose authorization lapsed, so the pod keeps its identity, and
	// with it its warm-up, health and homes, while it takes no call and is not probed until a signing restores it.
	Paused State = "paused"
)

func StateNames() []string {
	return []string{string(Serving), string(Draining), string(Empty), string(Paused)}
}

type Pod struct {
	Endpoint catalog.EndpointID
	BaseURL  string
	Host     string
	EHBPKey  []byte
	State    State
}

// why: a slot keeps its endpoint when a list replaces its pod, so homes, grants and probe records name the pod by
// what the list signed for it, its address and sealing key, and never carry one pod's state to the next.
func (p Pod) ID() string {
	sum := sha256.Sum256([]byte(p.BaseURL + "\n" + hex.EncodeToString(p.EHBPKey)))
	return hex.EncodeToString(sum[:12])
}

// why: a slot's role is its route's, as for any endpoint, so a list cannot change it.
type Slots map[catalog.EndpointID]struct{}

type List struct {
	Sequence uint64
	Pods     map[catalog.EndpointID]Pod
	// why: trusted times: when the log saw the newest signing of this list, and when a read of the pins repository last
	// found its pins_commit still main's head; zero, as for a list built by hand, authorizes nothing.
	signed, confirmed time.Time
	commit, name      string
	// why: the pods file's digest; a statement re-signing the same sequence renews the list only for the same file.
	digest [32]byte
}

var ErrList = errors.New("podpins: the pod list")

// why: http is allowed only on a loopback host, for a local stand-in.
func ParseList(canonical []byte, slots Slots) (map[catalog.EndpointID]Pod, error) {
	top, err := strictjson.Object(bytes.NewReader(canonical), "pods")
	if err != nil || top["pods"] == nil {
		return nil, fmt.Errorf("%w is not an object of pods: %w", ErrList, err)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(top["pods"], &entries); err != nil {
		return nil, fmt.Errorf("%w: pods is not an array: %w", ErrList, err)
	}
	pods := map[catalog.EndpointID]Pod{}
	for i, raw := range entries {
		p, err := parsePod(raw, slots)
		if err != nil {
			return nil, fmt.Errorf("%w: pod %d: %w", ErrList, i, err)
		}
		if err := distinct(pods, p); err != nil {
			return nil, fmt.Errorf("%w: pod %d: %w", ErrList, i, err)
		}
		pods[p.Endpoint] = p
	}
	return pods, nil
}

func distinct(pods map[catalog.EndpointID]Pod, p Pod) error {
	for _, other := range pods {
		switch {
		case other.Endpoint == p.Endpoint:
			return fmt.Errorf("fills slot %s twice", p.Endpoint)
		case other.Host == p.Host:
			return fmt.Errorf("puts slots %s and %s on one host, %s", other.Endpoint, p.Endpoint, p.Host)
		case bytes.Equal(other.EHBPKey, p.EHBPKey):
			return fmt.Errorf("gives slots %s and %s one key", other.Endpoint, p.Endpoint)
		}
	}
	return nil
}

func parsePod(raw json.RawMessage, slots Slots) (Pod, error) {
	fields, err := strictjson.Object(bytes.NewReader(raw), "base_url", "ehbp_key", "endpoint", "state")
	if err != nil || len(fields) != 4 {
		return Pod{}, fmt.Errorf("is not an object of exactly base_url, ehbp_key, endpoint and state: %w", err)
	}
	var endpoint, base, key, state string
	for name, into := range map[string]*string{"endpoint": &endpoint, "base_url": &base, "ehbp_key": &key, "state": &state} {
		if err := json.Unmarshal(fields[name], into); err != nil {
			return Pod{}, fmt.Errorf("%s is not a string", name)
		}
	}
	if _, ok := slots[catalog.EndpointID(endpoint)]; !ok {
		return Pod{}, fmt.Errorf("names %q, which is no pod slot of this image", endpoint)
	}
	p := Pod{Endpoint: catalog.EndpointID(endpoint), BaseURL: base}
	u, err := baseurl.Parse("base_url", "https://pod.example", base)
	if err != nil {
		return Pod{}, err
	}
	if strings.Trim(u.Path, "/") != "" || catalog.IsPodSlotHost(u.Hostname()) {
		return Pod{}, fmt.Errorf("base_url %q names a path or a slot placeholder", base)
	}
	p.Host = strings.ToLower(u.Hostname())
	if p.EHBPKey, err = parseKey(key); err != nil {
		return Pod{}, err
	}
	switch s := State(state); s {
	case Serving, Draining:
		p.State = s
		return p, nil
	case Empty, Paused:
	}
	return Pod{}, fmt.Errorf("state %q is not serving or draining", state)
}

func parseKey(text string) ([]byte, error) {
	key, err := hex.DecodeString(text)
	if err == nil && hex.EncodeToString(key) != text {
		err = errors.New("capital letters")
	}
	if err == nil {
		_, err = hpke.MLKEM768X25519().NewPublicKey(key)
	}
	if err != nil {
		return nil, fmt.Errorf("ehbp_key is not an X-Wing public key in lowercase hex: %w", err)
	}
	return key, nil
}

type Table struct {
	active atomic.Pointer[List]
	now    func(context.Context) (time.Time, error)
}

func (t *Table) Active() List {
	if t == nil {
		return List{}
	}
	if l := t.active.Load(); l != nil {
		return *l
	}
	return List{}
}

func (t *Table) Pod(endpoint catalog.EndpointID) (Pod, bool) {
	p, ok := t.Active().Pods[endpoint]
	return p, ok
}

func (t *Table) swap(l List) { t.active.Store(&l) }

// why: a pod is authorized only while its list's signature is recent and the pins repository was lately read naming
// that list's commit as main's head, both judged by trusted time at the call; without trusted time nothing is.
func (t *Table) trustedNow(ctx context.Context) (time.Time, error) {
	if t.now == nil {
		return time.Time{}, errors.New("no trusted clock")
	}
	now, err := t.now(ctx)
	if err != nil {
		return time.Time{}, fmt.Errorf("no trusted time: %w", err)
	}
	return now, nil
}

func authorizedAt(l List, now time.Time) error {
	switch {
	case now.Sub(l.signed) > FreshFor:
		return fmt.Errorf("list %d was signed too long ago to show it is still signed for", l.Sequence)
	case now.Sub(l.confirmed) > ConfirmFor:
		return fmt.Errorf("list %d was not lately read as signed for main's head", l.Sequence)
	}
	return nil
}

// why: trusted time comes first and the list is read after it, so a drain or replacement taken while the attestation
// ran is the list the call is judged by.
func (t *Table) authorized(ctx context.Context) (List, error) {
	now, err := t.trustedNow(ctx)
	if err != nil {
		return t.Active(), err
	}
	l := t.Active()
	return l, authorizedAt(l, now)
}

// why: the active list, its pods paused while their authorization has lapsed, so nothing places a call on or probes
// such a pod, yet nothing takes it for gone either.
func (t *Table) Current(ctx context.Context) List {
	l, err := t.authorized(ctx)
	if err == nil {
		return l
	}
	paused := make(map[catalog.EndpointID]Pod, len(l.Pods))
	for id, p := range l.Pods {
		p.State = Paused
		paused[id] = p
	}
	l.Pods = paused
	return l
}

func Diff(from, to List) string {
	seen := map[catalog.EndpointID]bool{}
	for id := range from.Pods {
		seen[id] = true
	}
	for id := range to.Pods {
		seen[id] = true
	}
	slots := slices.Sorted(maps.Keys(seen))
	var parts []string
	for _, id := range slots {
		was, now := describe(from.Pods, id), describe(to.Pods, id)
		if was != now {
			parts = append(parts, fmt.Sprintf("%s:%s->%s", id, was, now))
		}
	}
	if len(parts) == 0 {
		return "no slot changed"
	}
	return strings.Join(parts, ", ")
}

func describe(pods map[catalog.EndpointID]Pod, id catalog.EndpointID) string {
	p, ok := pods[id]
	if !ok {
		return "-"
	}
	return p.Host + "/" + string(p.State)
}
