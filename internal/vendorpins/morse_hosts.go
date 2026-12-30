package vendorpins

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"morse/backend/internal/attestation"
	"morse/backend/internal/pinsbranch"
	"morse/backend/internal/pinsig"
	"morse/backend/internal/upstream"
)

const morseHostsFeedDir = "morse-hosts"

type MorseHostsLoader struct {
	Config
	reported atomic.Uint64
}

func NewMorseHosts(c Config) *MorseHostsLoader {
	if c.Every == 0 {
		c.Every = pollEvery
	}
	return &MorseHostsLoader{Config: c}
}

func (l *MorseHostsLoader) Run(ctx context.Context) {
	if l.Mode == Off {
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

func (l *MorseHostsLoader) Poll(ctx context.Context) {
	if l.Mode == Off {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, pollTimeout)
	defer cancel()
	if err := l.once(ctx); err != nil && !errors.Is(err, errNotNewer) {
		l.observe(Event{Kind: Failed, From: attestation.ActiveMorsePins().Source, Err: err})
	}
}

func (l *MorseHostsLoader) floor() uint64 {
	return max(attestation.ActiveMorsePins().Source.Sequence, l.Floor, l.reported.Load())
}

func (l *MorseHostsLoader) branch() pinsbranch.Reader {
	return pinsbranch.Reader{
		Git: l.GitURL,
		Raw: l.RawURL,
		Do:  func(req *http.Request) (*http.Response, error) { return upstream.Do(l.Client, req) },
	}
}

func (l *MorseHostsLoader) once(ctx context.Context) error {
	branch := l.branch()
	commit, err := branch.Tip(ctx)
	if err != nil {
		return err
	}
	candidates, err := branch.Index(ctx, commit, morseHostsFeedDir)
	if err != nil {
		return err
	}
	var now time.Time
	clock := func() (time.Time, error) {
		if now.IsZero() {
			t, err := l.Now(ctx)
			if err != nil {
				return time.Time{}, fmt.Errorf("%w: %w", errNoTime, err)
			}
			now = t
		}
		return now, nil
	}
	for _, c := range candidates {
		err := l.take(ctx, branch, commit, c, clock)
		if err == nil || errors.Is(err, errNotNewer) || errors.Is(err, errNoTime) {
			return err
		}
		l.observe(Event{Kind: Failed, From: attestation.ActiveMorsePins().Source, Err: fmt.Errorf("%s: %w", c.Name, err)})
	}
	return nil
}

func (l *MorseHostsLoader) take(ctx context.Context, branch pinsbranch.Reader, commit string, c pinsbranch.Candidate, clock func() (time.Time, error)) error {
	statement, err := branch.File(ctx, commit, c.Statement, maxStatement)
	if err != nil {
		return err
	}
	if unverified, err := pinsig.ParseMorseHostsStatement(statement); err == nil && unverified.Sequence <= l.floor() {
		return errNotNewer
	}
	bundle, err := branch.File(ctx, commit, c.Bundle, maxStatement)
	if err != nil {
		return err
	}
	st, signed, err := pinsig.VerifyMorseHosts(statement, bundle, pinsig.Signer{Root: l.Root, Identity: l.Identity, Witnesses: l.Witnesses})
	if err != nil {
		return err
	}
	now, err := clock()
	if err != nil {
		return err
	}
	if err := pinsig.AdmitMorseHosts(st, l.floor()+1, signed, now, l.MaxAge); err != nil {
		return err
	}
	raw, err := branch.File(ctx, st.PinsCommit, pinsig.MorseHostsPinsFile, maxFile)
	if err != nil {
		return err
	}
	canonical, err := st.CheckFile(raw)
	if err != nil {
		return err
	}
	pins, err := attestation.ParseMorsePinsJSON(canonical)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(statement)
	next := attestation.MorseHostsSet{
		Pins:   pins,
		Source: attestation.VendorSource{Sequence: st.Sequence, StatementSHA256: hex.EncodeToString(sum[:])},
	}
	from := attestation.ActiveMorsePins().Source
	ev := Event{From: from, To: next.Source, Diff: fmt.Sprintf("images=%d boot=%d model=%d", len(pins.Images), len(pins.BootDigests), len(pins.ModelDigests))}
	switch l.Mode {
	case Off:
	case Enforce:
		attestation.SwapMorsePins(next)
		ev.Kind = Swapped
		l.observe(ev)
		if l.OnSwap != nil {
			l.OnSwap()
		}
	case Log:
		l.reported.Store(st.Sequence)
		ev.Kind = WouldSwap
		l.observe(ev)
	}
	return nil
}

func (l *MorseHostsLoader) observe(ev Event) {
	if l.Observe != nil {
		l.Observe(ev)
	}
}
