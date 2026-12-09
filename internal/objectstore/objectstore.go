package objectstore

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/sigv4"
	"morse/backend/internal/upstream"
)

const (
	service   = "s3"
	accessTTL = 5 * time.Minute
)

var errUnavailable = errors.New("objectstore: request failed")

type Bucket struct {
	Endpoint  *url.URL
	Region    string
	AccessKey string
	SecretKey string
	// SessionToken goes with temporary credentials, such as an AWS SSO session's, and is empty for a key of its own.
	SessionToken string
	Client       *http.Client
}

func (b *Bucket) Presign(method, key string, ttl time.Duration, now time.Time) string {
	return b.presign(method, key, ttl, now, nil)
}

// PresignUpload signs a PUT of exactly size bytes: Content-Length is a signed header, so the store refuses an upload
// of any other length.
func (b *Bucket) PresignUpload(key string, size int64, ttl time.Duration, now time.Time) string {
	return b.presign(http.MethodPut, key, ttl, now, &size)
}

func (b *Bucket) presign(method, key string, ttl time.Duration, now time.Time, contentLength *int64) string {
	signer := sigv4.Key{AccessKey: b.AccessKey, SecretKey: b.SecretKey, Region: b.Region, Service: service}
	headers := map[string]string{"host": b.Endpoint.Host}
	if contentLength != nil {
		headers["content-length"] = strconv.FormatInt(*contentLength, 10)
	}
	r := sigv4.Request{Method: method, Path: strings.TrimRight(b.Endpoint.EscapedPath(), "/") + "/" + escapeKey(key), Headers: headers, PayloadHash: sigv4.UnsignedPayload}
	query := url.Values{
		"X-Amz-Algorithm":     {sigv4.Algorithm},
		"X-Amz-Credential":    {signer.Credential(now)},
		"X-Amz-Date":          {now.UTC().Format(sigv4.DateFormat)},
		"X-Amz-Expires":       {strconv.Itoa(int(ttl / time.Second))},
		"X-Amz-SignedHeaders": {r.SignedHeaders()},
	}
	if b.SessionToken != "" {
		query.Set("X-Amz-Security-Token", b.SessionToken)
	}
	r.Query = sigv4.Query(query)
	return b.Endpoint.Scheme + "://" + b.Endpoint.Host + r.Path + "?" + r.Query + "&X-Amz-Signature=" + signer.Signature(r, now)
}

// Put stores body at key, with the Content-Type and Cache-Control the store answers it with.
func (b *Bucket) Put(ctx context.Context, key string, body []byte, contentType, cacheControl string) error {
	location := b.PresignUpload(key, int64(len(body)), accessTTL, time.Now())
	header := http.Header{"Content-Type": {contentType}, "Cache-Control": {cacheControl}}
	reply, err := upstream.Endpoint{BaseURL: location, HTTP: b.Client}.Call(ctx, upstream.Request{Method: http.MethodPut, Header: header, Body: body}, apierr.MaxErrorBody)
	if err != nil {
		return err
	}
	if reply.Status/100 != 2 {
		return errUnavailable
	}
	return nil
}

func (b *Bucket) Delete(ctx context.Context, key string) error {
	location := b.Presign(http.MethodDelete, key, accessTTL, time.Now())
	reply, err := upstream.Endpoint{BaseURL: location, HTTP: b.Client}.Call(ctx, upstream.Request{Method: http.MethodDelete}, apierr.MaxErrorBody)
	if err != nil {
		return err
	}
	if reply.Status/100 != 2 && reply.Status != http.StatusNotFound {
		return errUnavailable
	}
	return nil
}

func escapeKey(key string) string {
	parts := strings.Split(key, "/")
	for i, p := range parts {
		parts[i] = strings.ReplaceAll(url.PathEscape(p), "+", "%2B")
	}
	return strings.Join(parts, "/")
}

var ErrNotFound = errors.New("objectstore: no such key")

func (b *Bucket) Read(ctx context.Context, key string, offset, length, max int64) ([]byte, error) {
	location := b.Presign(http.MethodGet, key, accessTTL, time.Now())
	header := http.Header{"Accept": {"*/*"}}
	if length > 0 {
		header.Set("Range", "bytes="+strconv.FormatInt(offset, 10)+"-"+strconv.FormatInt(offset+length-1, 10))
	}
	reply, err := upstream.Endpoint{BaseURL: location, HTTP: b.Client}.Call(ctx, upstream.Request{Method: http.MethodGet, Header: header}, max)
	switch {
	case err != nil:
		return nil, err
	case reply.Status == http.StatusNotFound:
		return nil, ErrNotFound
	case length > 0 && (reply.Status != http.StatusPartialContent || int64(len(reply.Body)) != length):
		// why: a store that ignores Range answers 200 with the whole file; reading its first bytes as the asked span
		// would hand out the wrong square.
		return nil, errUnavailable
	case length == 0 && reply.Status != http.StatusOK:
		return nil, errUnavailable
	}
	return reply.Body, nil
}
