package door

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"

	"morse/backend/internal/affinity"
	"morse/backend/internal/dialect"
	"morse/backend/internal/seal"
)

var privacyVeilKey = []byte(`"privacy_veil"`)

// why: the enclave links no billing code, so the door names a key by its scheme alone; the relay refuses a token of
// that scheme that is no key before any chat is served.
const keyScheme = "sk_"

// why: a worker reads a sealed chat's privacy_veil only from the seal's head and refuses one in its body, and the door
// seals a plain chat itself, so it copies the body's ask there. An ask whose key is spelled with escapes is not copied,
// and the worker refuses it as misplaced, never serving it unveiled.
func (s *Server) veil(head *seal.Head, r *http.Request, body []byte) {
	if bytes.Contains(body, privacyVeilKey) {
		var ask struct {
			PrivacyVeil json.RawMessage `json:"privacy_veil"`
		}
		if json.Unmarshal(body, &ask) == nil && ask.PrivacyVeil != nil {
			head.PrivacyVeil = ask.PrivacyVeil
		}
	}
	// why: the Veil caches where it found details only under a partition, which the relay names for a key's chats it
	// reads and never for a login's. Accept both Authorization: Bearer and x-api-key so Anthropic SDK callers share the same partition.
	if token := veilKeyToken(r.Header); strings.HasPrefix(token, keyScheme) {
		hash := sha256.Sum256([]byte(token))
		partition := affinity.NewWorkerKey(s.door.CacheSecret()).VeilPartition(s.now(), hash[:])
		head.PrivacyVeilPartition = base64.RawURLEncoding.EncodeToString(partition)
	}
}

func veilKeyToken(h http.Header) string {
	scheme, token, ok := strings.Cut(h.Get("Authorization"), " ")
	if ok && strings.EqualFold(scheme, "Bearer") {
		if token = strings.TrimSpace(token); token != "" {
			return token
		}
	}
	return strings.TrimSpace(h.Get(dialect.HeaderAPIKey))
}
