package morsetee

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"morse/backend/internal/attestation"
	"morse/backend/internal/e2ee/ehbp"
	"morse/backend/internal/strictjson"
)

const (
	KeyReleaseChallengePath = "/v1/internal/morse-tee/challenge"
	KeyReleasePath          = "/v1/internal/morse-tee/release"

	maxKeyReleaseBody = 1 << 20
)

func (s *KeyReleaseService) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+KeyReleaseChallengePath, s.authenticated(s.handleChallenge))
	mux.HandleFunc("POST "+KeyReleasePath, s.authenticated(s.handleRelease))
	return mux
}

func (s *KeyReleaseService) authenticated(next func(http.ResponseWriter, *http.Request, Caller)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		caller, err := s.Authenticate(key)
		if !bearer || err != nil {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r, caller)
	}
}

func (s *KeyReleaseService) handleChallenge(w http.ResponseWriter, _ *http.Request, caller Caller) {
	ch, err := s.IssueChallenge(caller)
	if err != nil {
		writeKeyReleaseError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ch)
}

func (s *KeyReleaseService) handleRelease(w http.ResponseWriter, r *http.Request, caller Caller) {
	body, err := readBoundedBody(r.Body)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	var req struct {
		Nonce  string          `json:"nonce"`
		Report json.RawMessage `json:"report"`
	}
	if err := decodeStrictJSON(body, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	nonce, err := parseChallengeNonce(req.Nonce)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_nonce")
		return
	}
	sealed, err := s.Release(r.Context(), caller, ReleaseRequest{Nonce: nonce, Report: slices.Clone(req.Report)})
	if err != nil {
		writeKeyReleaseError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set(ehbp.HeaderEncapsulatedKey, sealed.EncapsulatedKey)
	_, _ = w.Write(sealed.Ciphertext)
}

func parseChallengeNonce(raw string) (attestation.Nonce, error) {
	var out attestation.Nonce
	if len(raw) != len(out)*2 || raw != strings.ToLower(raw) {
		return out, ErrChallengeUnknown
	}
	if _, err := hex.Decode(out[:], []byte(raw)); err != nil {
		return out, ErrChallengeUnknown
	}
	return out, nil
}

func readBoundedBody(r io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, maxKeyReleaseBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxKeyReleaseBody {
		return nil, errors.New("body too large")
	}
	return body, nil
}

func decodeStrictJSON(raw []byte, into any) error {
	if err := strictjson.UniqueKeys(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func writeKeyReleaseError(w http.ResponseWriter, err error) {
	if limited, ok := errors.AsType[RateLimitedError](err); ok {
		w.Header().Set("Retry-After", strconv.FormatInt(int64((limited.RetryAfter+time.Second-1)/time.Second), 10))
		writeJSONError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	switch {
	case errors.Is(err, ErrDisabled):
		writeJSONError(w, http.StatusServiceUnavailable, "morse_tee_disabled")
	case errors.Is(err, ErrHostNotEnrolled):
		writeJSONError(w, http.StatusForbidden, "host_not_enrolled")
	case errors.Is(err, ErrChallengeUnknown), errors.Is(err, ErrChallengeExpired):
		writeJSONError(w, http.StatusUnauthorized, "invalid_or_expired_nonce")
	default:
		writeJSONError(w, http.StatusForbidden, "attestation_failed")
	}
}

func writeJSONError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
	}{Error: code})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
