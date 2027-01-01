package worker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/clip"
	"morse/backend/internal/media"
	"morse/backend/internal/uuid"
)

type ClipSealing uint8

const (
	ClipUnsealed ClipSealing = iota
	ClipVendorUpload
	ClipEnclavePull
)

type SealedClips struct {
	Origin  clip.Origin
	Store   clip.Store
	Tickets clip.TicketKeys
	Client  *http.Client
	Now     func() time.Time
}

var errNoClipTickets = errors.New("worker: sealed clips need the fleet key their upload tickets are sealed under")

var (
	errClipsSealedOnly  = apierr.Invalid(http.StatusForbidden, "sealed_required", "This model's video is sealed under a key only the device that asked for it holds, so the worker takes the request only sealed and hands the key back only in a sealed reply.")
	errClipStoreRefused = apierr.Error{Status: http.StatusBadGateway, Type: "server_error", Code: "clip_store_refused", Message: "The relay asked for the video to go somewhere other than the sealed clip store."}
	errRefStoreRefused  = apierr.Error{Status: http.StatusBadGateway, Type: "server_error", Code: "ref_store_refused", Message: "The relay asked for a reference image to go somewhere other than the configured clip store."}
	errClipTicketsHeld  = apierr.Error{Status: http.StatusServiceUnavailable, Type: "server_error", Code: "ticket_key_pending", Message: "This enclave is taking the key its fleet seals clip and reference addresses under, which it does in the first minutes after it starts. Send the request again shortly."}
	errClipKeyRequired  = apierr.Invalid(http.StatusBadRequest, "clip_key_required", "This video is sealed under a key only the device that asked for it holds. Send that key, the clip_key its sealed POST /v1/videos reply carried, in the "+clip.KeyHeader+" header of a sealed request.")
	errClipKeyInvalid   = apierr.Invalid(http.StatusBadRequest, "clip_key_invalid", "The video does not open under the key in the "+clip.KeyHeader+" header, which must be the clip_key its sealed POST /v1/videos reply carried.")
	errClipUnopened     = apierr.Error{Status: http.StatusBadGateway, Type: "upstream_error", Code: "video_unreadable", Message: "The stored video does not open under its key."}
	errClipSealFailed   = apierr.Error{Status: http.StatusBadGateway, Type: "upstream_error", Code: "clip_seal_failed", Message: "The enclave could not seal and store the completed video."}
)

const clipPrefix = "video_"

var missingSealedObject = []int{http.StatusNotFound}

func clipName(id string) (string, bool) {
	raw, prefixed := strings.CutPrefix(id, clipPrefix)
	u, ok := uuid.Parse(raw)
	return clipPrefix + uuid.Format(u), prefixed && ok
}

func (w *InProcess) sealsClipsOf(route string) bool {
	return w.clips != nil && w.clipSealing[route] != ClipUnsealed
}

func (w *InProcess) prepareRefSlots(slots []media.RefSlot, deadline time.Time) (media.RefSealer, error) {
	if len(slots) == 0 {
		return nil, nil
	}
	if w.clips == nil {
		if w.inEnclave {
			return nil, errRefStoreRefused
		}
		return nil, nil
	}
	for _, slot := range slots {
		if !w.clips.Store.Holds(slot.PutURL) || !w.clips.Store.Holds(slot.GetURL) || !w.clips.Store.Holds(slot.DeleteURL) {
			return nil, errRefStoreRefused
		}
	}
	tickets, held := w.clips.Tickets()
	if !held {
		return nil, errClipTicketsHeld
	}
	origin := w.clips.Origin
	return func(slot media.RefSlot, mediaType string, plain []byte) (media.SealedRef, error) {
		key := clip.NewKey()
		refID := "ref_" + uuid.Format(uuid.New())
		r, err := clip.Seal(key, refID, bytes.NewReader(plain), int64(len(plain)))
		if err != nil {
			return media.SealedRef{}, err
		}
		sealed, err := io.ReadAll(r)
		if err != nil {
			return media.SealedRef{}, err
		}
		url := clip.RefTicket{Key: key, Ref: refID, Store: slot.GetURL, MediaType: mediaType, Deadline: deadline}.URL(origin, tickets)
		return media.SealedRef{Body: sealed, ContentType: "application/octet-stream", URL: url}, nil
	}, nil
}

func (s *SealedClips) client() *http.Client {
	if s.Client != nil {
		return s.Client
	}
	return http.DefaultClient
}

func (s *SealedClips) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *SealedClips) ticketOf(g JobGrant) (clip.Ticket, *clip.TicketKey, error) {
	name, ok := clipName(g.ID)
	if !ok || !s.Store.Holds(g.UploadURL) {
		return clip.Ticket{}, nil, errClipStoreRefused
	}
	tickets, held := s.Tickets()
	if !held {
		return clip.Ticket{}, nil, errClipTicketsHeld
	}
	key := clip.NewKey()
	return clip.Ticket{Key: key, Clip: name, Store: g.UploadURL, Deadline: g.Deadline}, tickets, nil
}

func (s *SealedClips) uploadURL(g JobGrant) (string, clip.Key, error) {
	t, tickets, err := s.ticketOf(g)
	if err != nil {
		return "", clip.Key{}, err
	}
	return t.URL(s.Origin, tickets), t.Key, nil
}

func (s *SealedClips) openSealTicket(ticketStr string) (clip.Ticket, error) {
	tickets, held := s.Tickets()
	if !held {
		return clip.Ticket{}, errClipTicketsHeld
	}
	t, err := clip.ParseTicket(tickets, ticketStr)
	switch {
	case errors.Is(err, clip.ErrTicketEpoch):
		return clip.Ticket{}, errClipTicketsHeld
	case err != nil, !s.Store.Holds(t.Store), t.VendorID == "":
		return clip.Ticket{}, apierr.ErrInvalidRequest
	case !s.now().Before(t.Deadline.Add(media.VideoUploadGrace)):
		return clip.Ticket{}, ErrVideoExpired
	}
	return t, nil
}

func (s *SealedClips) storeTicket(ctx context.Context, t clip.Ticket, plain io.Reader, size int64) error {
	if size < 0 {
		buf, err := io.ReadAll(io.LimitReader(plain, clip.MaxClipBytes+1))
		if err != nil {
			return errClipSealFailed
		}
		if int64(len(buf)) > clip.MaxClipBytes {
			return apierr.ErrRequestTooLarge
		}
		plain, size = bytes.NewReader(buf), int64(len(buf))
	}
	if size > clip.MaxClipBytes {
		return apierr.ErrRequestTooLarge
	}
	if _, outcome := clip.StoreClip(ctx, s.client(), t, plain, size); outcome != clip.Stored {
		return errClipSealFailed
	}
	return nil
}

func (s *SealedClips) openFromStore(ctx context.Context, storeURL string) (io.ReadCloser, int64, error) {
	if !s.Store.Holds(storeURL) {
		return nil, 0, errClipStoreRefused
	}
	return media.Stream(ctx, s.client(), storeURL, missingSealedObject)
}

func (s *SealedClips) open(id, sentKey string, sealed io.Reader, size int64) (io.Reader, int64, error) {
	name, ok := clipName(id)
	if !ok {
		return nil, 0, errClipUnopened
	}
	if sentKey == "" {
		return nil, 0, errClipKeyRequired
	}
	key, err := clip.ParseKey(sentKey)
	if err != nil {
		return nil, 0, errClipKeyInvalid
	}
	if size > 0 {
		if size, err = clip.PlainSize(size); err != nil {
			return nil, 0, errClipUnopened
		}
	}
	plain, err := clip.Open(key, name, sealed)
	switch {
	case errors.Is(err, clip.ErrInvalid):
		return nil, 0, errClipKeyInvalid
	case err != nil:
		return nil, 0, errClipUnopened
	}
	return plain, size, nil
}
