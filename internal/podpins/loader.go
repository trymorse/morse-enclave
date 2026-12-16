package podpins

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"time"

	"morse/backend/internal/pinsbranch"
	"morse/backend/internal/pinsig"
	"morse/backend/internal/upstream"
)

type Mode string

const (
	Off     Mode = "off"
	Enforce Mode = "enforce"
)

// why: empty is Enforce, so a statement takes effect only once the public signer has signed one for the environment.
func ParseMode(s string) (Mode, error) {
	switch m := Mode(s); m {
	case "":
		return Enforce, nil
	case Off, Enforce:
		return m, nil
	}
	return "", fmt.Errorf("pod pins mode %q is not off or enforce", s)
}

func Feed(environment string) string { return "pods-" + environment }

// why: no store in the enclave survives a restart where the host cannot replay it, and the branch's writer may list older
// statements alone, so a worker trusts a list only while its signature, timed by the log and judged by trusted time, is
// this recent; the signer signs the list again well inside this, and a slot sends nothing past it.
const FreshFor = 2 * time.Hour

// why: a recent signature may still be for a list main has since moved past; a slot sends only while a read of the pins
// repository within this found the list's pins_commit at main's head. A read finding main elsewhere ends that at once;
// this bounds only how long reads that fail keep a confirmation.
const ConfirmFor = 15 * time.Minute

const (
	maxStatement = 128 << 10
	maxFile      = 256 << 10
	pollEvery    = 2 * time.Minute
	pollTimeout  = time.Minute
)

type Kind uint8

const (
	Failed Kind = iota + 1
	Swapped
)

type Event struct {
	Kind Kind
	From uint64
	To   uint64
	Diff string
	Err  error
}

type Config struct {
	Mode           Mode
	Environment    string
	Client         *http.Client
	GitURL, RawURL string
	Signer         pinsig.Signer
	MaxAge         time.Duration
	// why: a statement below the sequence the image was built at is older than the image.
	Floor uint64
	// why: the proxies keep the highest list any of them took, so a restart or an older index cannot bring back a pod
	// a later list replaced or drained. The worker keeps none and refuses calls the relay did not grant to a pod.
	Kept  Kept
	Slots Slots
	// why: in the enclave this is the NSM attestation document's time, which the host cannot move.
	Now     func(context.Context) (time.Time, error)
	Observe func(Event)
	Every   time.Duration
}

type Kept interface {
	PodListFloor(ctx context.Context, environment string) (uint64, error)
	KeepPodList(ctx context.Context, environment string, sequence uint64) error
}

type Loader struct {
	Config
	Table *Table
	// why: the proxy's own poll and the registry's lock-held read are one reader of the branch; two at once could
	// publish their swaps out of the order they read main in. A one-place channel, so a read waiting on a poll gives
	// up at its own deadline instead of spending the registry lock's time behind it.
	turn chan struct{}
}

// why: the pod registry records one poll's word: at At main's head was Main, and the List, signed for Main, is
// authorized until Until. Main alone, with a zero List, still ends every authorization the registry holds for another
// head, whatever list this proxy holds; with no trusted time or main unread, Main is empty.
type Reading struct {
	Main      string
	List      List
	At, Until time.Time
}

func New(c Config) *Loader {
	if c.Every == 0 {
		c.Every = pollEvery
	}
	return &Loader{Config: c, Table: &Table{now: c.Now}, turn: make(chan struct{}, 1)}
}

func (l *Loader) Run(ctx context.Context) {
	if l.Mode == Off || len(l.Slots) == 0 {
		return
	}
	for {
		l.Poll(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(l.Every):
		}
	}
}

// why: the kept floor is checked and raised in one write; a list below what another proxy kept first is not served.
var ErrOvertaken = errors.New("podpins: another proxy kept a newer pod list")

var (
	errNotNewer = errors.New("podpins: no newer statement")
	errNoFeed   = errors.New("podpins: no pods statement signed for the environment yet")
	errNoTime   = errors.New("podpins: no trusted time")
	errRead     = errors.New("podpins: branch unread")
	// why: a valid signing of a commit main has left; it is passed over quietly while the signer catches up.
	errNotCurrent = errors.New("podpins: signed for a commit main has left")
)

func (l *Loader) Poll(ctx context.Context) { l.Read(ctx) }

// why: the pod registry takes its word on authorization from a poll made while it holds the registry's lock, so the
// order of its writes is the order main was read in, not when polls began or probes ended.
func (l *Loader) Read(ctx context.Context) (Reading, bool) {
	if l.Mode == Off || len(l.Slots) == 0 {
		return Reading{}, false
	}
	select {
	case l.turn <- struct{}{}:
	case <-ctx.Done():
		return Reading{}, false
	}
	defer func() { <-l.turn }()
	ctx, cancel := context.WithTimeout(ctx, pollTimeout)
	defer cancel()
	reading, err := l.once(ctx)
	if err != nil && !errors.Is(err, errNotNewer) {
		l.observe(Event{Kind: Failed, From: l.Table.Active().Sequence, Err: err})
	}
	return reading, reading.Main != ""
}

// why: the floor is inclusive: a restarted proxy takes the list it last took again, and a list signed again at the
// held sequence renews it, while a list the shared store moved past renews nothing.
func (l *Loader) floor(ctx context.Context) (uint64, error) {
	floor := max(l.Table.Active().Sequence, l.Floor)
	if l.Kept == nil {
		return floor, nil
	}
	kept, err := l.Kept.PodListFloor(ctx, l.Environment)
	if err != nil {
		return 0, fmt.Errorf("%w: the kept pod list floor: %w", errRead, err)
	}
	return max(floor, kept), nil
}

func (l *Loader) branch() pinsbranch.Reader {
	return pinsbranch.Reader{Git: l.GitURL, Raw: l.RawURL, Do: func(req *http.Request) (*http.Response, error) { return upstream.Do(l.Client, req) }}
}

// why: a feed the branch does not hold yet is no failure: no pods statement has been signed for the environment. The
// trusted time is read before the repository, so a reading is dated no later than what it read, and a list found no
// longer current stops at once, never waiting on the clock.
func (l *Loader) once(ctx context.Context) (Reading, error) {
	at, clockErr := l.Now(ctx)
	branch := l.branch()
	refs, err := branch.Refs(ctx)
	if err != nil {
		return Reading{}, err
	}
	main, err := l.main(refs)
	if err != nil {
		return Reading{}, err
	}
	if clockErr != nil {
		_, err := l.newest(ctx, branch, refs, main)
		if errors.Is(err, errNoFeed) {
			return Reading{}, nil
		}
		return Reading{}, cmp.Or(err, fmt.Errorf("%w: %w", errNoTime, clockErr))
	}
	seen := Reading{Main: main, At: at}
	floor, err := l.newest(ctx, branch, refs, main)
	switch {
	case errors.Is(err, errNoFeed):
		return seen, nil
	case errors.Is(err, ErrOvertaken), err != nil && !errors.Is(err, errNotNewer):
		return seen, err
	}
	confirmed, err := l.confirm(ctx, floor, main, at)
	if err != nil || confirmed.Sequence == 0 {
		return seen, err
	}
	seen.List, seen.Until = confirmed, minTime(at.Add(ConfirmFor), confirmed.signed.Add(FreshFor))
	return seen, nil
}

func (l *Loader) newest(ctx context.Context, branch pinsbranch.Reader, refs map[string]string, main string) (uint64, error) {
	floor, err := l.floor(ctx)
	if err != nil {
		return 0, err
	}
	if held := l.Table.Active(); held.Sequence < floor {
		l.lapse(held)
	}
	commit, ok := refs[pinsbranch.Branch]
	if !ok {
		return floor, fmt.Errorf("%w: the pins repository advertises no %s", errRead, pinsbranch.Branch)
	}
	candidates, err := branch.Index(ctx, commit, Feed(l.Environment))
	if errors.Is(err, pinsbranch.ErrNotFound) {
		return floor, errNoFeed
	}
	if err != nil {
		return floor, err
	}
	err = l.walk(ctx, branch, commit, main, floor, candidates)
	if errors.Is(err, ErrOvertaken) {
		l.lapse(l.Table.Active())
	}
	return floor, err
}

// why: where main is, once read, is known even if a later read of this poll fails, so a held list whose commit it is
// not ends its confirmation at once; only facts left unread keep the ConfirmFor grace.
func (l *Loader) main(refs map[string]string) (string, error) {
	main, ok := refs[pinsbranch.Main]
	if !ok {
		return "", fmt.Errorf("%w: the pins repository advertises no %s", errRead, pinsbranch.Main)
	}
	if held := l.Table.Active(); held.commit != main {
		l.lapse(held)
	}
	return main, nil
}

// why: a list is confirmed only while main's head is its commit and the shared floor, written again in one step since
// the floor read before the walk may be overtaken, is its sequence; main elsewhere or a newer floor ends it at once,
// and a failed read leaves it to lapse after ConfirmFor.
func (l *Loader) confirm(ctx context.Context, floor uint64, main string, at time.Time) (List, error) {
	held := l.Table.Active()
	if held.Sequence == 0 {
		return List{}, nil
	}
	if held.Sequence < floor || held.commit != main {
		l.lapse(held)
		return List{}, nil
	}
	if l.Kept != nil {
		err := l.Kept.KeepPodList(ctx, l.Environment, held.Sequence)
		if errors.Is(err, ErrOvertaken) {
			l.lapse(held)
		}
		if err != nil {
			return List{}, fmt.Errorf("confirming pod list %d: %w", held.Sequence, err)
		}
	}
	held.confirmed = at
	l.Table.swap(held)
	return held, nil
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// why: a stop is published before anything else is awaited.
func (l *Loader) lapse(held List) {
	if held.Sequence == 0 {
		return
	}
	held.confirmed = time.Time{}
	l.Table.swap(held)
}

// why: the index is newest first. A forged, broken or not-current candidate is passed over for the next, before it
// moves the floor or a pod, but an unread one ends the walk, so whoever can block a read cannot make the loader take
// an older list over a newer one.
func (l *Loader) walk(ctx context.Context, branch pinsbranch.Reader, commit, main string, floor uint64, candidates []pinsbranch.Candidate) error {
	held := l.Table.Active()
	for _, c := range candidates {
		if c.Sequence < floor || c.Sequence == held.Sequence && c.Name == held.name && held.commit == main {
			return errNotNewer
		}
		err := l.take(ctx, branch, commit, main, floor, c)
		if errors.Is(err, errNotCurrent) {
			continue
		}
		if err == nil || errors.Is(err, errNoTime) || errors.Is(err, errRead) || errors.Is(err, errNotNewer) {
			return err
		}
		l.observe(Event{Kind: Failed, From: l.Table.Active().Sequence, Err: fmt.Errorf("%s: %w", c.Name, err)})
	}
	return errNotNewer
}

func (l *Loader) read(ctx context.Context, branch pinsbranch.Reader, commit, path string, limit int64) ([]byte, error) {
	raw, err := branch.File(ctx, commit, path, limit)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errRead, err)
	}
	return raw, nil
}

// why: a statement is judged by what it signs before its pods file is fetched, so a signing for a head main has left is
// passed over even when its file cannot be read.
func (l *Loader) take(ctx context.Context, branch pinsbranch.Reader, commit, main string, floor uint64, c pinsbranch.Candidate) error {
	statement, err := l.read(ctx, branch, commit, c.Statement, maxStatement)
	if err != nil {
		return err
	}
	bundle, err := l.read(ctx, branch, commit, c.Bundle, maxStatement)
	if err != nil {
		return err
	}
	st, signed, err := l.verify(ctx, statement, bundle, floor)
	if err != nil {
		return err
	}
	if st.Sequence != c.Sequence {
		return fmt.Errorf("%w: the index names sequence %d for a statement signed at %d", ErrList, c.Sequence, st.Sequence)
	}
	if st.PinsCommit != main {
		return errNotCurrent
	}
	next, err := l.content(ctx, branch, st, signed)
	if err != nil {
		return err
	}
	next.name = c.Name
	from := l.Table.Active()
	renews := next.Sequence == from.Sequence
	if renews && next.digest != from.digest {
		return fmt.Errorf("%w: %s signs sequence %d again for another pods file", ErrList, c.Name, from.Sequence)
	}
	// why: the floor is kept before the list serves, so no proxy serves a list a restart could fall back from; a list
	// whose floor was not kept ends the walk and is offered again on the next poll.
	if l.Kept != nil {
		err := l.Kept.KeepPodList(ctx, l.Environment, next.Sequence)
		if errors.Is(err, ErrOvertaken) {
			return fmt.Errorf("%w: %w", errNotNewer, err)
		}
		if err != nil {
			return fmt.Errorf("%w: keeping the pod list floor at %d: %w", errRead, next.Sequence, err)
		}
	}
	if renews {
		l.renew(from, next)
		return nil
	}
	l.Table.swap(next)
	l.observe(Event{Kind: Swapped, From: from.Sequence, To: next.Sequence, Diff: Diff(from, next)})
	return nil
}

// why: a renewal keeps the held pods and their readiness; it moves only the signing it is authorized by, and a held
// list signed for a commit main left takes the current signing even when that signing is not the later one.
func (l *Loader) renew(from, next List) {
	if next.signed.After(from.signed) || next.commit != from.commit {
		from.signed, from.commit, from.name = next.signed, next.commit, next.name
		l.Table.swap(from)
	}
}

func (l *Loader) verify(ctx context.Context, statement, bundle []byte, floor uint64) (pinsig.PodsStatement, time.Time, error) {
	st, signed, err := pinsig.VerifyPods(statement, bundle, l.Signer)
	if err != nil {
		return pinsig.PodsStatement{}, time.Time{}, err
	}
	now, err := l.Now(ctx)
	if err != nil {
		return pinsig.PodsStatement{}, time.Time{}, fmt.Errorf("%w: %w", errNoTime, err)
	}
	if err := pinsig.AdmitPods(st, l.Environment, floor, signed, now, l.MaxAge); err != nil {
		return pinsig.PodsStatement{}, time.Time{}, err
	}
	return st, signed, nil
}

func (l *Loader) content(ctx context.Context, branch pinsbranch.Reader, st pinsig.PodsStatement, signed time.Time) (List, error) {
	raw, err := l.read(ctx, branch, st.PinsCommit, pinsig.PodsFile(st.Environment), maxFile)
	if err != nil {
		return List{}, err
	}
	canonical, err := st.CheckFile(raw)
	if err != nil {
		return List{}, err
	}
	pods, err := ParseList(canonical, l.Slots)
	if err != nil {
		return List{}, err
	}
	return List{Sequence: st.Sequence, Pods: pods, signed: signed, commit: st.PinsCommit, digest: sha256.Sum256(canonical)}, nil
}

func (l *Loader) observe(e Event) {
	if l.Observe != nil {
		l.Observe(e)
	}
}
