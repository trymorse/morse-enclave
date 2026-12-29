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
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	xdraw "golang.org/x/image/draw"
	_ "golang.org/x/image/webp"

	"morse/backend/internal/media"
	"morse/backend/internal/upstream"
	"morse/backend/internal/web"
)

const (
	MaxBytes     = 24 << 10
	MaxEdge      = 256
	HeroMaxBytes = 90 << 10
	HeroMaxEdge  = 960
	MaxCount     = 8

	maxRead      = 2 << 20
	maxPixels    = 16_000_000
	maxSide      = 8_192
	timeout      = 5 * time.Second
	maxRedirects = 3
	maxLink      = 2048
	smallerWidth = "1024"
)

type Preset struct {
	MaxEdge  int
	MaxBytes int
}

var (
	ThumbPreset = Preset{MaxEdge: MaxEdge, MaxBytes: MaxBytes}
	HeroPreset  = Preset{MaxEdge: HeroMaxEdge, MaxBytes: HeroMaxBytes}
)

type Pair struct {
	Thumb string
	Hero  string
}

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
	// why: a custom DialContext turns HTTP/2 off unless asked for, and L.L.Bean's Akamai answers HTTP/1.1 with 403 Access Denied.
	transport.ForceAttemptHTTP2 = true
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
	return f.FetchPreset(ctx, link, ThumbPreset)
}

func (f *Fetcher) FetchPreset(ctx context.Context, link string, preset Preset) (string, bool) {
	data, step := f.fetchPreset(ctx, link, preset)
	fetches.Add(step, 1)
	return data, step == StepOK
}

func (f *Fetcher) FetchPair(ctx context.Context, link string) (Pair, bool) {
	body, step := f.download(ctx, link)
	if step != StepOK {
		fetches.Add(step, 1)
		return Pair{}, false
	}
	src, step := decodeImage(body)
	if step != StepOK {
		fetches.Add(step, 1)
		return Pair{}, false
	}
	hero, step := encodePreset(src, HeroPreset)
	if step != StepOK {
		fetches.Add(step, 1)
		return Pair{}, false
	}
	thumb, step := encodePreset(src, ThumbPreset)
	if step != StepOK {
		fetches.Add(step, 1)
		return Pair{}, false
	}
	fetches.Add(StepOK, 1)
	return Pair{Thumb: thumb, Hero: hero}, true
}

func (f *Fetcher) fetchPreset(ctx context.Context, link string, preset Preset) (string, string) {
	body, step := f.download(ctx, link)
	if step != StepOK {
		return "", step
	}
	return shrinkPreset(body, preset)
}

func (f *Fetcher) download(ctx context.Context, link string) ([]byte, string) {
	if link == "" || len(link) > maxLink {
		return nil, StepLink
	}
	// why: BigCommerce's feed links can still hold the {:size} placeholder its storefront fills, and its CDN answers 404 to it.
	u, err := url.Parse(upgraded(strings.ReplaceAll(link, "{:size}", "original")))
	if err != nil || !allowedLink(u) {
		return nil, StepLink
	}
	body, step := f.getBytes(ctx, u)
	if step != StepPixels {
		return body, step
	}
	// why: a photo past the pixel cap is stored large, and the shop's image service sends a smaller copy when asked for one.
	smaller, ok := smallerLink(u)
	if !ok {
		return nil, StepPixels
	}
	return f.getBytes(ctx, smaller)
}

func (f *Fetcher) getBytes(ctx context.Context, u *url.URL) ([]byte, string) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// why: upstream.Do never follows a redirect, so each hop is read here and held to the same link rule as the first;
	// following them by hand also sends no Referer, which would tell the next host which shop's picture led it there.
	var resp *http.Response
	for hops := 0; ; hops++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, StepLink
		}
		req.Header.Set("Accept", "image/webp, image/jpeg, image/png, image/gif")
		req.Header.Set("User-Agent", UserAgent)
		resp, err = upstream.Do(f.client, req)
		if err != nil {
			return nil, failedStep(ctx, err)
		}
		next, moved := redirectTo(u, resp)
		if !moved {
			break
		}
		resp.Body.Close()
		if hops == maxRedirects || !allowedLink(next) {
			return nil, StepRedirect
		}
		u = next
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, statusStep(resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRead+1))
	switch {
	case err != nil:
		return nil, failedStep(ctx, err)
	case len(body) > maxRead:
		return nil, StepTooBig
	case len(body) == 0:
		return nil, StepDecode
	}
	if step := checkHeader(body); step != StepOK {
		return nil, step
	}
	return body, StepOK
}

// why: Shopify serves the size a file name names (photo_4000x.jpg, photo_1024x768.jpg) whatever width the query asks for.
var shopifySize = regexp.MustCompile(`_(\d+x\d*|x\d+)(\.[A-Za-z0-9]+)$`)

// why: Shopify, Fastly's Image Optimizer and imgix all read a width query and scale the stored photo to it.
func smallerLink(u *url.URL) (*url.URL, bool) {
	out := *u
	if strings.HasPrefix(u.Path, "/cdn/shop/") || u.Hostname() == "cdn.shopify.com" {
		dir, file := path.Split(u.Path)
		out.Path = dir + shopifySize.ReplaceAllString(file, "$2")
		out.RawPath = ""
	}
	q := out.Query()
	if q.Get("width") == smallerWidth && out.Path == u.Path {
		return nil, false
	}
	q.Set("width", smallerWidth)
	out.RawQuery = q.Encode()
	return &out, true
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

func checkHeader(data []byte) string {
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 || format == "jpeg" && media.TooManyScans(data) {
		return StepDecode
	}
	if cfg.Width > maxSide || cfg.Height > maxSide || cfg.Width*cfg.Height > maxPixels {
		return StepPixels
	}
	return StepOK
}

func decodeImage(data []byte) (image.Image, string) {
	if step := checkHeader(data); step != StepOK {
		return nil, step
	}
	src, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, StepDecode
	}
	return src, StepOK
}

func shrink(data []byte) (string, string) {
	return shrinkPreset(data, ThumbPreset)
}

func shrinkPreset(data []byte, preset Preset) (string, string) {
	src, step := decodeImage(data)
	if step != StepOK {
		return "", step
	}
	return encodePreset(src, preset)
}

func encodePreset(src image.Image, preset Preset) (string, string) {
	flat := flatten(scaledTo(src, preset.MaxEdge))
	for _, q := range qualities {
		var out bytes.Buffer
		if jpeg.Encode(&out, flat, &jpeg.Options{Quality: q}) != nil {
			return "", StepShrink
		}
		if out.Len() <= preset.MaxBytes {
			return "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(out.Bytes()), StepOK
		}
	}
	return "", StepShrink
}

func scaledTo(src image.Image, maxEdge int) image.Image {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= maxEdge && h <= maxEdge {
		return src
	}
	if w >= h {
		h, w = max(1, h*maxEdge/w), maxEdge
	} else {
		w, h = max(1, w*maxEdge/h), maxEdge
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
