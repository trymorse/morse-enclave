// Package lookup relays the app's agent tools' reads of public JSON APIs, so the third party sees
// the proxy's address instead of the user's.
package lookup

import (
	"context"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"morse/backend/internal/apierr"
	"morse/backend/internal/flight"
	"morse/backend/internal/plans/limits"
	"morse/backend/internal/retryafter"
	"morse/backend/internal/upstream"
)

// UserAgent identifies the relay to every service. Wikipedia and MET Norway refuse anonymous clients
// and ask for a way to reach the operator.
const UserAgent = "Morse/1.0 (https://trymorse.ai; hello@trymorse.ai)"

const (
	MaxReplyBytes  = 2 << 20
	maxQueryBytes  = 4 << 10
	callTimeout    = 15 * time.Second
	cacheEntries   = 4096
	cacheBytes     = 64 << 20
	busyRetryAfter = 30 * time.Second
)

var (
	ErrNotFound    = apierr.Invalid(http.StatusNotFound, "lookup_not_found", "No such lookup.")
	ErrBadQuery    = apierr.Invalid(http.StatusBadRequest, "invalid_lookup_query", "The lookup's query string is malformed.")
	ErrUnavailable = apierr.Error{Status: http.StatusBadGateway, Type: "upstream_error", Code: "lookup_unavailable", Message: "The lookup service is unavailable."}
	ErrBusy        = apierr.Error{Status: http.StatusServiceUnavailable, Type: "upstream_error", Code: "lookup_busy", Message: "The lookup service is busy. Retry after the time in the Retry-After header."}
)

type Busy struct{ RetryAfter time.Duration }

func (b Busy) Error() string { return "lookup: busy, retry after " + b.RetryAfter.String() }

type service struct {
	Service
	endpoint upstream.Endpoint
}

type Relay struct {
	services map[string]service
	cache    *cache
	flight   flight.Group[[]byte]
	now      func() time.Time
}

func New(services map[string]Service, client *http.Client, now func() time.Time) *Relay {
	built := make(map[string]service, len(services))
	for name, s := range services {
		built[name] = service{s, endpointFor(s, client)}
	}
	return &Relay{services: built, cache: newCache(cacheEntries, cacheBytes), now: now}
}

func endpointFor(s Service, client *http.Client) upstream.Endpoint {
	return upstream.Endpoint{BaseURL: s.Base, Auth: s.AuthHeader, HTTP: client, Failed: ErrUnavailable,
		Refuse: func(r upstream.Reply) error {
			switch r.Status {
			case http.StatusTooManyRequests:
				return Busy{RetryAfter: retryAfter(r.Header)}
			case http.StatusNotFound:
				return ErrNotFound
			}
			return fmt.Errorf("%w: status %d", ErrUnavailable, r.Status)
		},
		Confirm: func(get func(string) string) error {
			if contentType := get("Content-Type"); !isJSON(contentType) {
				return fmt.Errorf("%w: Content-Type %q", ErrUnavailable, contentType)
			}
			return nil
		},
	}
}

type Lookup struct {
	Limit  limits.SharedLimit
	Cached bool
}

//sumtype:decl
type resolved interface{ isResolved() }

type cachedTarget struct {
	service service
	key     string
	query   url.Values
	path    string
}

type bypassTarget struct {
	limit  limits.SharedLimit
	source QuerySource
	query  url.Values
	path   string
}

func (cachedTarget) isResolved() {}
func (bypassTarget) isResolved() {}

func (s service) allows(path string) bool {
	switch {
	case s.Source != nil:
		return s.Source.Allows(path)
	case s.QuerySource != nil:
		return s.QuerySource.Allows(path)
	default:
		return slices.Contains(s.Paths, path)
	}
}

func resolveQuerySource(name, path string, s service, query url.Values) (resolved, error) {
	switch k := s.QuerySource.CanonicalKey("/"+path, query).(type) {
	case QueryCache:
		return cachedTarget{service: s, key: name + "/" + path + "?" + k.Key, query: query, path: path}, nil
	case QueryBypass:
		return bypassTarget{limit: s.Limit, source: s.QuerySource, query: query, path: path}, nil
	case QueryInvalid:
		return nil, ErrBadQuery
	}
	panic("lookup: unreachable QueryKey")
}

func (r *Relay) resolve(name, path, rawQuery string) (resolved, error) {
	s, ok := r.services[name]
	if !ok || !s.allows("/"+path) {
		return nil, ErrNotFound
	}
	if len(rawQuery) > maxQueryBytes {
		return nil, ErrBadQuery
	}
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, ErrBadQuery
	}
	for k := range s.AuthQuery {
		query.Del(k)
	}
	if s.Source != nil {
		// why: a Source answers by path alone, so a query string on it must neither miss nor crowd the shared cache.
		return cachedTarget{service: s, key: name + "/" + path, query: query, path: path}, nil
	}
	if s.QuerySource != nil {
		return resolveQuerySource(name, path, s, query)
	}
	return cachedTarget{service: s, key: name + "/" + path + "?" + query.Encode(), query: query, path: path}, nil
}

func (r *Relay) Look(service, path, rawQuery string) (Lookup, error) {
	got, err := r.resolve(service, path, rawQuery)
	if err != nil {
		return Lookup{}, err
	}
	switch t := got.(type) {
	case cachedTarget:
		_, hit := r.cache.get(t.key, r.now())
		return Lookup{Limit: t.service.Limit, Cached: hit}, nil
	case bypassTarget:
		// why: a local query-source answer makes no upstream call, so Look marks it cached to skip shared vendor quota.
		return Lookup{Limit: t.limit, Cached: true}, nil
	}
	panic("lookup: unreachable resolved")
}

func (r *Relay) ContentType(service, path string) string {
	s, ok := r.services[service]
	if !ok {
		return "application/json"
	}
	if s.Source != nil {
		return s.Source.ContentType("/" + path)
	}
	if s.QuerySource != nil {
		return s.QuerySource.ContentType("/" + path)
	}
	return "application/json"
}

func (r *Relay) Get(ctx context.Context, service, path, rawQuery string) ([]byte, error) {
	got, err := r.resolve(service, path, rawQuery)
	if err != nil {
		return nil, err
	}
	switch t := got.(type) {
	case bypassTarget:
		body, err := t.source.Get(ctx, "/"+t.path, t.query)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		return body, nil
	case cachedTarget:
		return r.getCached(ctx, t)
	}
	panic("lookup: unreachable resolved")
}

func (r *Relay) getCached(ctx context.Context, t cachedTarget) ([]byte, error) {
	if body, hit := r.cache.get(t.key, r.now()); hit {
		return body, nil
	}
	return r.flight.Do(ctx, t.key, callTimeout, func(ctx context.Context) ([]byte, error) {
		return r.fetchCached(ctx, t)
	})
}

func (r *Relay) fetchCached(ctx context.Context, t cachedTarget) ([]byte, error) {
	if t.service.Source != nil {
		return r.fetchSource(ctx, t)
	}
	if t.service.QuerySource != nil {
		return r.fetchQuerySource(ctx, t)
	}
	body, ttl, err := r.call(ctx, t.service, "/"+t.path+"?"+withAuth(t.query, t.service.AuthQuery))
	if err == nil && ttl > 0 {
		r.cache.put(t.key, body, r.now().Add(ttl))
	}
	return body, err
}

func (r *Relay) fetchSource(ctx context.Context, t cachedTarget) ([]byte, error) {
	body, err := t.service.Source.Get(ctx, "/"+t.path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	r.cache.put(t.key, body, r.now().Add(t.service.TTL(nil, r.now())))
	return body, nil
}

func (r *Relay) fetchQuerySource(ctx context.Context, t cachedTarget) ([]byte, error) {
	body, err := t.service.QuerySource.Get(ctx, "/"+t.path, t.query)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if ttl := t.service.TTL(nil, r.now()); ttl > 0 {
		r.cache.put(t.key, body, r.now().Add(ttl))
	}
	return body, nil
}

func withAuth(query, auth url.Values) string {
	all := url.Values{}
	for _, v := range []url.Values{query, auth} {
		for k, vs := range v {
			all[k] = append(all[k], vs...)
		}
	}
	return all.Encode()
}

func (r *Relay) call(ctx context.Context, s service, target string) ([]byte, time.Duration, error) {
	reply, err := s.endpoint.JSON(ctx, upstream.Request{Method: http.MethodGet, Path: target, Header: http.Header{"User-Agent": {UserAgent}}}, new(json.RawMessage), MaxReplyBytes)
	if err != nil {
		return nil, 0, err
	}
	return reply.Body, s.TTL(reply.Header, r.now()), nil
}

func isJSON(contentType string) bool {
	media, _, err := mime.ParseMediaType(contentType)
	return err == nil && (media == "application/json" || strings.HasSuffix(media, "+json"))
}

func retryAfter(h http.Header) time.Duration {
	if wait, ok := retryafter.Parse(h.Get("Retry-After"), time.Now()); ok && wait > 0 {
		return wait
	}
	return busyRetryAfter
}
