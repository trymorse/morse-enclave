// Package pinsbranch reads signed statements from the statements/images branch of the public
// trymorse/morse-pins repository with no credentials. A read takes the
// branch's tip from the one request git ls-remote makes, then reads every file at that commit from
// raw.githubusercontent.com, so it sees one snapshot that a later push cannot change under it. The files and
// index.json it reads are in the format sign.yml's commit step (trymorse/morse-pins .github/workflows/sign.yml,
// id: commit) writes; this package reads that format and defines none of its own. Nothing it returns is
// trusted: the caller verifies each statement's signature.
package pinsbranch

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// GitURL answers info/refs?service=git-upload-pack without credentials, and is not part of the
	// rate-limited REST API.
	GitURL = "https://github.com/trymorse/morse-pins.git"
	// RawURL serves <commit>/<path>. A path at a commit never changes, so its 5-minute cache is never stale.
	RawURL = "https://raw.githubusercontent.com/trymorse/morse-pins"
	// Branch is the one branch sign.yml writes.
	Branch = "refs/heads/statements/images"
	// why: the branch the signer signs from; a statement whose pins_commit is no longer its head was signed for a
	// past state of the pins.
	Main = "refs/heads/main"
	// MaxCandidates is how many index entries a reader walks.
	MaxCandidates = 10
	// why: an image statement lists every build still named, at some 336 bytes each, and grew from 23 builds on Nov 1,
	// 2026 to 234 (79 KB) two months later. The apps read a receipt's bundle up to 512 KiB, and it holds this statement
	// whole beside some 20 KB more, so a longer statement would reach no app.
	MaxImageStatement = 448 << 10

	maxRefs  = 4 << 20
	maxIndex = 64 << 10

	entryTime  = "2006-01-02T15:04:05Z"
	entryStamp = "20060102T150405Z"
)

var (
	commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
	ErrNotFound   = errors.New("pinsbranch: no such file at the commit")
)

// Reader reads the branch. Git and Raw override GitURL and RawURL. Do sends a request, which carries no
// Authorization header.
type Reader struct {
	Git string
	Raw string
	Do  func(*http.Request) (*http.Response, error)
}

// Candidate is one entry of an index, with the paths of its statement and bundle at the index's commit.
type Candidate struct {
	Name      string
	Sequence  uint64
	Statement string
	Bundle    string
}

// Tip returns the commit Branch points at, from the git smart-HTTP ref advertisement.
func (r Reader) Tip(ctx context.Context) (string, error) {
	tips, err := r.Heads(ctx, Branch)
	if err != nil {
		return "", err
	}
	return tips[0], nil
}

// why: one advertisement names every head at one moment, so a reader that compares the statements branch with Main
// reads both from the same answer.
func (r Reader) Heads(ctx context.Context, names ...string) ([]string, error) {
	advertised, err := r.Refs(ctx)
	if err != nil {
		return nil, err
	}
	return pick(r.git(), advertised, names)
}

func (r Reader) git() string {
	if r.Git == "" {
		return GitURL
	}
	return r.Git
}

// why: a reader learns where Main is from an advertisement even when it lacks another head.
func (r Reader) Refs(ctx context.Context) (map[string]string, error) {
	git := r.git()
	body, err := r.get(ctx, git+"/info/refs?service=git-upload-pack", maxRefs)
	if err != nil {
		return nil, fmt.Errorf("read the tip of %s: %w", Branch, err)
	}
	lines := bufio.NewReader(bytes.NewReader(body))
	if first, err := readPkt(lines); err != nil || string(first) != "# service=git-upload-pack\n" {
		return nil, fmt.Errorf("read the tip of %s: %s does not speak git smart HTTP", Branch, git)
	}
	if flush, err := readPkt(lines); err != nil || flush != nil {
		return nil, fmt.Errorf("read the tip of %s: %s sent no flush after its service line", Branch, git)
	}
	advertised := map[string]string{}
	for {
		line, err := readPkt(lines)
		if err != nil {
			return nil, fmt.Errorf("read the tip of %s: %w", Branch, err)
		}
		if line == nil {
			return advertised, nil
		}
		line, _, _ = bytes.Cut(bytes.TrimSuffix(line, []byte("\n")), []byte{0})
		sha, name, ok := strings.Cut(string(line), " ")
		if !ok || !commitPattern.MatchString(sha) {
			return nil, fmt.Errorf("read the tip of %s: a ref line reads %q", Branch, line)
		}
		advertised[name] = sha
	}
}

func pick(git string, advertised map[string]string, names []string) ([]string, error) {
	tips := make([]string, len(names))
	for i, name := range names {
		sha, ok := advertised[name]
		if !ok {
			return nil, fmt.Errorf("%s advertises no %s", git, name)
		}
		tips[i] = sha
	}
	return tips, nil
}

// Index reads <dir>/index.json at commit, the order a reader offers candidates in. The format is the one
// sign.yml's commit step (trymorse/morse-pins .github/workflows/sign.yml, id: commit) writes: a JSON array of
// objects with exactly the keys sequence (an integer of at least 1), time (UTC, as 2026-11-10T07:29:37Z),
// statement (<dir>/<sequence>-<compact time>.statement.json) and bundle (the same stem with .sigstore.json),
// highest sequence first. The paths must be the ones the entry's own sequence and time derive, so no entry
// names a file outside dir or another entry's file. Any malformed entry refuses the whole index, as does an
// empty one. Every entry must be well formed, but only the first MaxCandidates are offered. The index only orders the candidates: the signature over
// each statement decides whether it is trusted.
func (r Reader) Index(ctx context.Context, commit, dir string) ([]Candidate, error) {
	raw, err := r.File(ctx, commit, dir+"/index.json", maxIndex)
	if err != nil {
		return nil, err
	}
	candidates, err := ParseIndex(raw, dir)
	if err != nil {
		return nil, fmt.Errorf("at %s: %w", commit, err)
	}
	return candidates, nil
}

func ParseIndex(raw []byte, dir string) ([]Candidate, error) {
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("%s/index.json is not a JSON array: %w", dir, err)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("%s/index.json lists no statement", dir)
	}
	var candidates []Candidate
	for i, raw := range entries {
		c, err := parseEntry(raw, dir)
		if err != nil {
			return nil, fmt.Errorf("%s/index.json: entry %d: %w", dir, i, err)
		}
		if i > 0 && !before(c, candidates[i-1]) {
			return nil, fmt.Errorf("%s/index.json: entry %d has sequence %d, not below the %d before it", dir, i, c.Sequence, candidates[i-1].Sequence)
		}
		candidates = append(candidates, c)
	}
	return candidates[:min(len(candidates), MaxCandidates)], nil
}

// why: sign.yml now keeps only the newest signing per sequence, but indexes written before that change — and any
// directory not re-signed since — still list a sequence twice newest first; one sequence's names differ only in
// their fixed-width UTC stamp, so the earlier name is the earlier signing.
func before(c, prev Candidate) bool {
	return c.Sequence < prev.Sequence || c.Sequence == prev.Sequence && c.Name < prev.Name
}

func parseEntry(raw json.RawMessage, dir string) (Candidate, error) {
	var e struct {
		Sequence  *uint64 `json:"sequence"`
		Time      *string `json:"time"`
		Statement *string `json:"statement"`
		Bundle    *string `json:"bundle"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return Candidate{}, fmt.Errorf("is not an object of sequence, time, statement and bundle: %w", err)
	}
	if e.Sequence == nil || e.Time == nil || e.Statement == nil || e.Bundle == nil {
		return Candidate{}, errors.New("lacks one of sequence, time, statement and bundle")
	}
	if *e.Sequence < 1 {
		return Candidate{}, errors.New("has a sequence below 1")
	}
	at, err := time.Parse(time.RFC3339, *e.Time)
	if err != nil || at.Format(entryTime) != *e.Time {
		return Candidate{}, fmt.Errorf("has the time %q, not UTC as YYYY-MM-DDTHH:MM:SSZ", *e.Time)
	}
	stem := fmt.Sprintf("%s/%d-%s", dir, *e.Sequence, at.Format(entryStamp))
	if *e.Statement != stem+".statement.json" || *e.Bundle != stem+".sigstore.json" {
		return Candidate{}, fmt.Errorf("names %q and %q, not %s.statement.json and %s.sigstore.json", *e.Statement, *e.Bundle, stem, stem)
	}
	return Candidate{Name: path.Base(*e.Statement), Sequence: *e.Sequence, Statement: *e.Statement, Bundle: *e.Bundle}, nil
}

// File reads path at commit from the raw host, up to limit bytes.
func (r Reader) File(ctx context.Context, commit, path string, limit int64) ([]byte, error) {
	if !commitPattern.MatchString(commit) {
		return nil, fmt.Errorf("read %s: %q is not a commit", path, commit)
	}
	base := r.Raw
	if base == "" {
		base = RawURL
	}
	body, err := r.get(ctx, base+"/"+commit+"/"+path, limit)
	if err != nil {
		return nil, fmt.Errorf("read %s at %s: %w", path, commit, err)
	}
	return body, nil
}

func (r Reader) get(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := r.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%w: %s answered 404", ErrNotFound, url)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("%s answered more than %d bytes", url, limit)
	}
	return body, nil
}

func readPkt(r *bufio.Reader) ([]byte, error) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, errors.New("the ref advertisement ends before its flush")
	}
	n, err := strconv.ParseUint(string(size[:]), 16, 16)
	if err != nil || (n > 0 && n < 4) {
		return nil, fmt.Errorf("a pkt-line length reads %q", size)
	}
	if n == 0 {
		return nil, nil
	}
	line := make([]byte, n-4)
	if _, err := io.ReadFull(r, line); err != nil {
		return nil, errors.New("the ref advertisement ends inside a pkt-line")
	}
	return line, nil
}
