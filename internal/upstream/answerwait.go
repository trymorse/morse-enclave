package upstream

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
)

const HeaderWait = 2 * time.Minute

// why: Go's HTTP/1 client fails a reply whose trailer is longer than its read buffer, 4 KiB unless set. An ML-DSA-65
// signature is 4,412 bytes of a Morse GPU host's usage trailer and of the worker's. The Rust servers' client reads 16 KiB.
const TrailerRoom = 16 << 10

// why: a vendor may send a whole reply's headers only once it has written all of it, as late as its stream would end.
// In the week to Dec 12, 2026, 4 of some 79,000 Phala and Heabsy streams ran past 10 minutes, the longest silent wait.
const WholeWait = 10 * time.Minute

var errNoAnswer = errors.New("upstream: no reply headers within the endpoint's answer wait")

// why: ResponseHeaderTimeout is a transport's, not a request's, so a longer wait needs a transport without one. One
// such clone per base transport keeps those calls on one pool of connections.
var patientTransports = struct {
	sync.Mutex
	of map[*http.Transport]*http.Transport
}{of: map[*http.Transport]*http.Transport{}}

func awaiting(client *http.Client, wait time.Duration) *http.Client {
	if client == nil {
		return nil
	}
	p, ok := PatienceOf(client.Transport)
	if !ok || p.HeaderWait() <= 0 || wait <= p.HeaderWait() {
		return client
	}
	c := *client
	c.Transport = answerDeadline{next: p.WithoutHeaderWait(), wait: wait}
	return &c
}

// why: a transport that keeps pools of its own, as an attested pin does, cannot be cloned here, so it hands over a
// round tripper on its own pools that has no header wait.
type Patient interface {
	HeaderWait() time.Duration
	WithoutHeaderWait() http.RoundTripper
}

func PatienceOf(t http.RoundTripper) (Patient, bool) {
	switch t := t.(type) {
	case *http.Transport:
		return plainTransport{t}, true
	case Patient:
		return t, true
	}
	return nil, false
}

type plainTransport struct{ base *http.Transport }

func (t plainTransport) HeaderWait() time.Duration { return t.base.ResponseHeaderTimeout }

func (t plainTransport) WithoutHeaderWait() http.RoundTripper {
	patientTransports.Lock()
	defer patientTransports.Unlock()
	if patient, ok := patientTransports.of[t.base]; ok {
		return patient
	}
	patient := t.base.Clone()
	patient.ResponseHeaderTimeout = 0
	patientTransports.of[t.base] = patient
	return patient
}

type answerDeadline struct {
	next http.RoundTripper
	wait time.Duration
}

func (d answerDeadline) RoundTrip(req *http.Request) (*http.Response, error) {
	// why: only this copy's context is cancelled, so the caller reads a missed deadline as the vendor unreachable and
	// not as its own request cancelled.
	ctx, cancel := context.WithCancelCause(req.Context())
	timer := time.AfterFunc(d.wait, func() { cancel(errNoAnswer) })
	resp, err := d.next.RoundTrip(req.WithContext(ctx))
	if !timer.Stop() && err == nil {
		resp.Body.Close()
		err = errNoAnswer
	}
	if err != nil {
		cancel(nil)
		return nil, err
	}
	resp.Body = canceledOnClose{ReadCloser: resp.Body, cancel: cancel}
	return resp, nil
}

type canceledOnClose struct {
	io.ReadCloser
	cancel context.CancelCauseFunc
}

func (b canceledOnClose) Close() error {
	defer b.cancel(nil)
	return b.ReadCloser.Close()
}
