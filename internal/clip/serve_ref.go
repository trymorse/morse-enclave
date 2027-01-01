package clip

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/upstream"
)

const (
	MaxRefBytes     = 32 << 20
	defaultRefStall = 10 * time.Second
	refReplyChunk   = 8 << 10
)

var (
	errNoRef          = apierr.Invalid(http.StatusNotFound, "not_found", "No reference image waits at this address.")
	errRefLapsed      = apierr.Invalid(http.StatusGone, "ref_expired", "This reference address has expired.")
	errRefFetchFailed = apierr.Error{Status: http.StatusBadGateway, Type: "upstream_error", Code: "store_failed", Message: "The sealed reference image could not be read from storage."}
	errRefUnreadable  = apierr.Error{Status: http.StatusBadGateway, Type: "upstream_error", Code: "ref_unreadable", Message: "The stored reference image does not open under its key."}
)

func (rc *Receiver) ServeRef(w http.ResponseWriter, r *http.Request) {
	rc.ServeRefWithStall(w, r, defaultRefStall)
}

func (rc *Receiver) ServeRefWithStall(w http.ResponseWriter, r *http.Request, stall time.Duration) {
	key, held := rc.Tickets()
	if !held {
		rc.Observe(Refused)
		apierr.SetRetryAfter(w, 5*time.Second)
		apierr.WriteError(w, errNoTicketKey)
		return
	}
	t, err := ParseRefTicket(key, r.PathValue("ticket"))
	now := rc.Now()
	switch {
	case err != nil, !rc.Store.Holds(t.Store):
		rc.Observe(Refused)
		apierr.WriteError(w, errNoRef)
		return
	case !now.Before(t.Deadline):
		rc.Observe(Refused)
		apierr.WriteError(w, errRefLapsed)
		return
	}
	select {
	case rc.refSlots <- struct{}{}:
		defer func() { <-rc.refSlots }()
	default:
		rc.Observe(Busy)
		apierr.SetRetryAfter(w, 5*time.Second)
		apierr.WriteError(w, errBusy)
		return
	}
	rc.streamRef(w, r, t, stall)
}

func (rc *Receiver) streamRef(w http.ResponseWriter, r *http.Request, t RefTicket, stall time.Duration) {
	ctx, cancel := context.WithDeadline(r.Context(), t.Deadline)
	defer cancel()
	resp, refusal, outcome := rc.fetchRef(ctx, t.Store)
	if refusal != nil {
		rc.Observe(outcome)
		apierr.WriteError(w, *refusal)
		return
	}
	defer resp.Body.Close()
	maxSealed := SealedSize(MaxRefBytes)
	if resp.ContentLength > maxSealed {
		rc.Observe(StoreFailed)
		apierr.WriteError(w, errRefUnreadable)
		return
	}
	plainLen := int64(-1)
	if resp.ContentLength >= 0 {
		var err error
		if plainLen, err = PlainSize(resp.ContentLength); err != nil {
			rc.Observe(StoreFailed)
			apierr.WriteError(w, errRefUnreadable)
			return
		}
	}
	if r.Method == http.MethodHead {
		writeRefHeaders(w.Header(), t.MediaType, plainLen)
		w.WriteHeader(http.StatusOK)
		rc.Observe(Served)
		return
	}
	plain, err := Open(t.Key, t.Ref, io.LimitReader(resp.Body, maxSealed+1))
	if err != nil {
		rc.Observe(StoreFailed)
		apierr.WriteError(w, errRefUnreadable)
		return
	}
	writeRefHeaders(w.Header(), t.MediaType, plainLen)
	w.WriteHeader(http.StatusOK)
	if err := writeRefBody(w, plain, stall); err != nil {
		rc.Observe(StoreFailed)
		// why: ending normally would close a cut reply cleanly, so a vendor could read it as the whole picture.
		panic(http.ErrAbortHandler)
	}
	rc.Observe(Served)
}

func writeRefBody(w http.ResponseWriter, r io.Reader, stall time.Duration) error {
	ctrl := http.NewResponseController(w)
	buf := make([]byte, refReplyChunk)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			_ = ctrl.SetWriteDeadline(time.Now().Add(stall))
			if _, werr := w.Write(buf[:n]); werr != nil {
				_ = ctrl.SetWriteDeadline(time.Time{})
				return werr
			}
			_ = ctrl.Flush()
			_ = ctrl.SetWriteDeadline(time.Time{})
		}
		switch {
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return err
		}
	}
}

func (rc *Receiver) fetchRef(ctx context.Context, storeURL string) (*http.Response, *apierr.Error, Outcome) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, storeURL, nil)
	if err != nil {
		return nil, &errRefFetchFailed, StoreFailed
	}
	resp, err := upstream.Do(rc.Client, req)
	if err != nil {
		return nil, &errRefFetchFailed, StoreFailed
	}
	if resp.StatusCode == http.StatusOK {
		return resp, nil, Served
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotFound:
		return nil, &errNoRef, Refused
	case http.StatusForbidden:
		return nil, &errRefLapsed, Refused
	default:
		return nil, &errRefFetchFailed, StoreFailed
	}
}

func writeRefHeaders(h http.Header, mediaType string, plainLen int64) {
	h.Set("Content-Type", mediaType)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if plainLen >= 0 {
		h.Set("Content-Length", strconv.FormatInt(plainLen, 10))
	}
}
