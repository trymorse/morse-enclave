package health

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

const (
	RefusedAssetUnavailable = "asset_unavailable"
	RefusedContentRejected  = "content_rejected"
	RefusedNoAsset          = "no_asset"
	RefusedStateCanceled    = "state_canceled"
	RefusedStateExpired     = "state_expired"
	RefusedStateFailed      = "state_failed"
	RefusedStateUnknown     = "state_unknown"
	RefusedUntrustedLink    = "untrusted_link"
)

var ResultRefusals = []string{
	RefusedAssetUnavailable, RefusedContentRejected, RefusedNoAsset, RefusedStateCanceled, RefusedStateExpired,
	RefusedStateFailed, RefusedStateUnknown, RefusedUntrustedLink,
}

type ResultRefused struct {
	Why string
	Err error
}

func (r ResultRefused) Error() string { return r.Err.Error() }

func (r ResultRefused) Unwrap() error { return r.Err }

func WhyRefused(err error) string {
	refused, _ := errors.AsType[ResultRefused](err)
	return refused.Why
}

// why: a link's query and the rest of its path carry a signature or a person's file name, and its user info a
// credential, so a refused link is named by its scheme, host and first path segment alone (issue #3402).
type Link struct {
	Scheme, Host, Segment string
}

const unreadableLink = "unreadable"

// why: a vendor writes the link, so a host or segment is cut to a length a log line keeps (a DNS name is at most 253).
const (
	maxLinkHost    = 253
	maxLinkSegment = 64
)

func LinkOf(raw string) Link {
	u, err := url.Parse(raw)
	if err != nil {
		return Link{Scheme: unreadableLink, Host: unreadableLink}
	}
	segment, _, _ := strings.Cut(strings.TrimPrefix(u.EscapedPath(), "/"), "/")
	return Link{Scheme: clipped(u.Scheme, maxLinkSegment), Host: clipped(u.Host, maxLinkHost), Segment: clipped(segment, maxLinkSegment)}
}

func clipped(s string, at int) string {
	if len(s) <= at {
		return s
	}
	return s[:at]
}

func (l Link) String() string { return l.Scheme + "://" + l.Host + "/" + l.Segment }

type LinkRefused struct {
	At  Link
	Err error
}

func (l LinkRefused) Error() string { return fmt.Sprintf("%v: %s", l.Err, l.At) }

func (l LinkRefused) Unwrap() error { return l.Err }

func UntrustedLink(raw string, err error) ResultRefused {
	return ResultRefused{Why: RefusedUntrustedLink, Err: LinkRefused{At: LinkOf(raw), Err: err}}
}
