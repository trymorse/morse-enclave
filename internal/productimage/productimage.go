package productimage

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"expvar"
	"image"
	"image/color"
	"image/draw"
	_ "image/gif"
	"image/jpeg"
	_ "image/png"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	xdraw "golang.org/x/image/draw"
	_ "golang.org/x/image/webp"

	"morse/backend/internal/upstream"
	"morse/backend/internal/web"
)

const (
	MaxBytes = 24 << 10
	MaxEdge  = 256
	MaxCount = 8

	maxRead      = 2 << 20
	maxPixels    = 16_000_000
	timeout      = 5 * time.Second
	maxRedirects = 3
	maxLink      = 2048
)

// why: Cloudflare's bot wall answers a request with no User-Agent with 403 cf-mitigated: challenge, and serves an honest one.
const UserAgent = "Mozilla/5.0 (compatible; MorseImageFetch/1.0)"

var qualities = []int{82, 70, 58, 46, 34}

const (
	StepLink     = "link"
	StepRedirect = "redirect"
	StepConnect  = "connect"
	StepTimeout  = "timeout"
	StepTooBig   = "too_big"
	StepDecode   = "decode"
	StepPixels   = "pixels"
	StepShrink   = "shrink"
	StepOK       = "ok"
)

var fetches = expvar.NewMap("productimage_fetches")

func statusStep(code int) string {
	return "status_" + strconv.Itoa(code/100) + "xx"
}

type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

type Fetcher struct {
	client *http.Client
}

func New() *Fetcher { return NewWith(net.DefaultResolver, &net.Dialer{Timeout: timeout}, nil) }

func NewWith(resolver Resolver, dialer Dialer, trust *http.Transport) *Fetcher {
	var transport *http.Transport
	if trust != nil {
		transport = trust.Clone()
	} else {
		transport = &http.Transport{}
	}
	transport.Proxy = nil
	transport.DisableKeepAlives = true
	transport.ResponseHeaderTimeout = timeout
	transport.DialContext = guardedDial(resolver, dialer)
	return &Fetcher{client: &http.Client{Transport: transport}}
}

var errNotPublic = errors.New("productimage: the host is not on a public network")

func guardedDial(resolver Resolver, dialer Dialer) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		addrs, err := resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		if len(addrs) == 0 {
			return nil, errNotPublic
		}
		for _, a := range addrs {
			if !web.PublicAddr(a.WithZone("").Unmap()) {
				return nil, errNotPublic
			}
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(addrs[0].String(), port))
	}
}

func allowedLink(u *url.URL) bool {
	if u.Scheme != "https" || u.User != nil || u.Hostname() == "" {
		return false
	}
	return u.Port() == "" || u.Port() == "443"
}

func upgraded(link string) string {
	scheme, rest, ok := strings.Cut(link, ":")
	if !ok {
		return link
	}
	plain := strings.EqualFold(scheme, "http")
	if !plain && !strings.EqualFold(scheme, "https") {
		return link
	}
	out := "https://" + strings.TrimLeft(rest, "/")
	if !plain {
		return out
	}
	u, err := url.Parse(out)
	if err != nil || u.Port() != "80" {
		return out
	}
	u.Host = strings.TrimSuffix(u.Host, ":80")
	return u.String()
}

func (f *Fetcher) Fetch(ctx context.Context, link string) (string, bool) {
	data, step := f.fetch(ctx, link)
	fetches.Add(step, 1)
	return data, step == StepOK
}

func (f *Fetcher) fetch(ctx context.Context, link string) (string, string) {
	if link == "" || len(link) > maxLink {
		return "", StepLink
	}
	u, err := url.Parse(upgraded(link))
	if err != nil || !allowedLink(u) {
		return "", StepLink
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// why: upstream.Do never follows a redirect, so each hop is read here and held to the same link rule as the first;
	// following them by hand also sends no Referer, which would tell the next host which shop's picture led it there.
	var resp *http.Response
	for hops := 0; ; hops++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return "", StepLink
		}
		req.Header.Set("Accept", "image/webp, image/jpeg, image/png, image/gif")
		req.Header.Set("User-Agent", UserAgent)
		resp, err = upstream.Do(f.client, req)
		if err != nil {
			return "", failedStep(ctx, err)
		}
		next, moved := redirectTo(u, resp)
		if !moved {
			break
		}
		resp.Body.Close()
		if hops == maxRedirects || !allowedLink(next) {
			return "", StepRedirect
		}
		u = next
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", statusStep(resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRead+1))
	switch {
	case err != nil:
		return "", failedStep(ctx, err)
	case len(body) > maxRead:
		return "", StepTooBig
	case len(body) == 0:
		return "", StepDecode
	}
	return shrink(body)
}

func failedStep(ctx context.Context, err error) string {
	var timedOut interface{ Timeout() bool }
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timedOut) && timedOut.Timeout()) {
		return StepTimeout
	}
	return StepConnect
}

func redirectTo(from *url.URL, resp *http.Response) (*url.URL, bool) {
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		return nil, false
	}
	next, err := from.Parse(resp.Header.Get("Location"))
	if err != nil || resp.Header.Get("Location") == "" {
		return &url.URL{}, true
	}
	return next, true
}

func shrink(data []byte) (string, string) {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		return "", StepDecode
	}
	if cfg.Width*cfg.Height > maxPixels {
		return "", StepPixels
	}
	src, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return "", StepDecode
	}
	flat := flatten(scaled(src))
	for _, q := range qualities {
		var out bytes.Buffer
		if jpeg.Encode(&out, flat, &jpeg.Options{Quality: q}) != nil {
			return "", StepShrink
		}
		if out.Len() <= MaxBytes {
			return "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(out.Bytes()), StepOK
		}
	}
	return "", StepShrink
}

func scaled(src image.Image) image.Image {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= MaxEdge && h <= MaxEdge {
		return src
	}
	if w >= h {
		h, w = max(1, h*MaxEdge/w), MaxEdge
	} else {
		w, h = max(1, w*MaxEdge/h), MaxEdge
	}
	dst := image.NewRGBA(image.Rect(0, 0, w, h))
	xdraw.CatmullRom.Scale(dst, dst.Bounds(), src, b, xdraw.Over, nil)
	return dst
}

func flatten(src image.Image) image.Image {
	b := src.Bounds()
	dst := image.NewRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	draw.Draw(dst, dst.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
	draw.Draw(dst, dst.Bounds(), src, b.Min, draw.Over)
	return dst
}
