// Package sigv4 signs AWS Signature Version 4 requests. Callers choose how the
// signature travels (an Authorization header or a presigned query) and which
// headers and payload hash the canonical request names.
package sigv4

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	Algorithm       = "AWS4-HMAC-SHA256"
	UnsignedPayload = "UNSIGNED-PAYLOAD"
	DateFormat      = "20060102T150405Z"
)

type Key struct {
	AccessKey, SecretKey string
	Region, Service      string
}

// Request is a canonical request's parts. Path is already escaped, Query is
// canonical (see Query), and Headers maps lowercase names to trimmed values.
type Request struct {
	Method      string
	Path        string
	Query       string
	Headers     map[string]string
	PayloadHash string
}

func PayloadHash(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// why: AWS sorts the canonical query after percent-encoding, so an escaped name (%, below every unreserved byte) can sort first.
func Query(values url.Values) string {
	type pair struct{ name, value string }
	var pairs []pair
	for name, vs := range values {
		for _, value := range vs {
			pairs = append(pairs, pair{escape(name), escape(value)})
		}
	}
	slices.SortFunc(pairs, func(a, b pair) int {
		return cmp.Or(strings.Compare(a.name, b.name), strings.Compare(a.value, b.value))
	})
	encoded := make([]string, len(pairs))
	for i, p := range pairs {
		encoded[i] = p.name + "=" + p.value
	}
	return strings.Join(encoded, "&")
}

func escape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func (r Request) SignedHeaders() string {
	return strings.Join(slices.Sorted(maps.Keys(r.Headers)), ";")
}

func (k Key) Scope(now time.Time) string {
	return now.UTC().Format("20060102") + "/" + k.Region + "/" + k.Service + "/aws4_request"
}

func (k Key) Credential(now time.Time) string {
	return k.AccessKey + "/" + k.Scope(now)
}

func (k Key) Signature(r Request, now time.Time) string {
	var canonical strings.Builder
	for _, name := range slices.Sorted(maps.Keys(r.Headers)) {
		canonical.WriteString(name + ":" + r.Headers[name] + "\n")
	}
	request := strings.Join([]string{r.Method, r.Path, r.Query, canonical.String(), r.SignedHeaders(), r.PayloadHash}, "\n")
	digest := sha256.Sum256([]byte(request))
	toSign := strings.Join([]string{Algorithm, now.UTC().Format(DateFormat), k.Scope(now), hex.EncodeToString(digest[:])}, "\n")
	key := []byte("AWS4" + k.SecretKey)
	for _, part := range []string{now.UTC().Format("20060102"), k.Region, k.Service, "aws4_request"} {
		key = hmacSHA256(key, part)
	}
	return hex.EncodeToString(hmacSHA256(key, toSign))
}

func (k Key) Authorization(r Request, now time.Time) string {
	return Algorithm + " Credential=" + k.Credential(now) + ", SignedHeaders=" + r.SignedHeaders() + ", Signature=" + k.Signature(r, now)
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}
