// test-kind: Scenario in the simulated world

package placephotos

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"morse/backend/internal/lookup"
	"morse/backend/internal/productimage"
)

type fakeResolver struct{}

func (fakeResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
}

type redirectDialer struct{ target string }

func (d redirectDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, d.target)
}

func makeTestPNG() []byte {
	img := image.NewRGBA(image.Rect(0, 0, 320, 240))
	for y := 0; y < 240; y++ {
		for x := 0; x < 320; x++ {
			img.SetRGBA(x, y, color.RGBA{R: uint8(x % 256), G: uint8(y % 256), B: 120, A: 255})
		}
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

func checkPrivacyCase(t *testing.T, mode, consent, key string, zdr bool) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Referer") != "" || r.Header.Get("X-Forwarded-For") != "" {
			t.Errorf("upstream saw leaked header")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"type":"locations","results":[]}`))
	}))
	defer srv.Close()
	b := NewBrave(Config{BaseURL: srv.URL, APIKey: key, ZDR: zdr, HTTPClient: srv.Client()})
	q := url.Values{"name": {"La Playa Inn"}, "lat": {"34.41"}, "lon": {"-119.69"}}
	if mode != "" {
		q.Set("mode", mode)
	}
	if consent != "" {
		q.Set("consent", consent)
	}
	body, err := b.Get(context.Background(), EnrichPath, q)
	if err != nil {
		t.Fatalf("Get(%q, zdr=%v, consent=%q, key=%q): %v", mode, zdr, consent, key, err)
	}
	var got Enrichment
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	shouldCall := key != "" && (mode == "anonymous" || (mode == "private" && (zdr || consent == "tap" || consent == "setting")) || (mode == "e2ee" && consent == "tap"))
	if shouldCall != (calls.Load() > 0) {
		t.Fatalf("calls=%d wantCall=%v for mode=%q zdr=%v consent=%q key=%q", calls.Load(), shouldCall, mode, zdr, consent, key)
	}
	wantRequiresZDR := mode == "private" && !zdr && consent != "tap" && consent != "setting"
	if got.RequiresZDR != wantRequiresZDR {
		t.Fatalf("requires_zdr=%v want=%v for mode=%q zdr=%v consent=%q key=%q", got.RequiresZDR, wantRequiresZDR, mode, zdr, consent, key)
	}
	if !shouldCall && got.Source != "open" {
		t.Fatalf("source=%q want=open for mode=%q zdr=%v consent=%q key=%q", got.Source, mode, zdr, consent, key)
	}
}

func TestPrivacyModeMatrixNeverLeaksToBrave(t *testing.T) {
	for _, mode := range []string{"", "e2ee", "private", "anonymous", "unknown"} {
		for _, zdr := range []bool{false, true} {
			for _, consent := range []string{"", "auto", "setting", "tap", "junk"} {
				for _, key := range []string{"", "test-key"} {
					checkPrivacyCase(t, mode, consent, key, zdr)
				}
			}
		}
	}
}

func newTestImageFetcher(t *testing.T, imgSrv *httptest.Server) *productimage.Fetcher {
	t.Helper()
	imgURL, err := url.Parse(imgSrv.URL)
	if err != nil {
		t.Fatalf("parse img url: %v", err)
	}
	base, ok := imgSrv.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport")
	}
	transport := base.Clone()
	transport.TLSClientConfig.ServerName = "127.0.0.1"
	return productimage.NewWith(fakeResolver{}, redirectDialer{target: imgURL.Host}, transport)
}

func mustEnrich(t *testing.T, b *Brave, q url.Values) Enrichment {
	t.Helper()
	raw, err := b.Get(context.Background(), EnrichPath, q)
	if err != nil {
		t.Fatalf("Get(%v): %v", q, err)
	}
	var got Enrichment
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return got
}

func newStubBraveServer(t *testing.T, searchCalls, poiCalls *atomic.Int32) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/res/v1/local/place_search") {
			searchCalls.Add(1)
			q := r.URL.Query()
			if q.Get("latitude") == "" || q.Get("longitude") == "" {
				t.Errorf("missing coordinate query parameters")
			}
			_, _ = w.Write([]byte(`{"type":"locations","results":[{"id":"poi-1","title":"La Playa Inn","coordinates":[34.4101,-119.6901],"description":"Colonial inn near West Beach","price_range":"$$$","rating":{"ratingValue":4.84,"reviewCount":288},"thumbnail":{"src":"https://images.example/p1.png"},"pictures":{"results":[{"src":"https://images.example/p1.png"},{"src":"https://images.example/p2.png"},{"src":"https://images.example/p3.png"}]}}]}`))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/res/v1/local/pois") {
			poiCalls.Add(1)
		}
	}))
}

func TestEnrichReadsDocumentedBraveFieldsAndSplitsThumbVsFull(t *testing.T) {
	pngBytes := makeTestPNG()
	imgSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(pngBytes)
	}))
	defer imgSrv.Close()
	fetcher := newTestImageFetcher(t, imgSrv)

	var searchCalls, poiCalls atomic.Int32
	braveSrv := newStubBraveServer(t, &searchCalls, &poiCalls)
	defer braveSrv.Close()

	b := NewBrave(Config{BaseURL: braveSrv.URL, APIKey: "k", HTTPClient: braveSrv.Client(), Images: fetcher})

	q := url.Values{"name": {"La Playa Inn"}, "lat": {"34.41"}, "lon": {"-119.69"}, "mode": {"anonymous"}}
	thumb := mustEnrich(t, b, q)
	if searchCalls.Load() != 1 || poiCalls.Load() != 0 {
		t.Fatalf("thumb made search=%d poi=%d calls, want 1 and 0", searchCalls.Load(), poiCalls.Load())
	}
	if thumb.Rating == nil || thumb.Rating.Score != 4.8 || thumb.Rating.Count != 288 {
		t.Fatalf("rating = %#v, want 4.8 (288)", thumb.Rating)
	}
	if thumb.PriceTier != "$$$" || len(thumb.Photos) != 1 || !strings.HasPrefix(thumb.Photos[0].URL, "data:image/jpeg;base64,") {
		t.Fatalf("unexpected thumb enrichment: %#v", thumb)
	}

	q.Set("detail", "full")
	rawFull, err := b.Get(context.Background(), EnrichPath, q)
	if err != nil {
		t.Fatalf("full Get: %v", err)
	}
	var full Enrichment
	if err := json.Unmarshal(rawFull, &full); err != nil {
		t.Fatalf("unmarshal full: %v", err)
	}
	if poiCalls.Load() != 0 || searchCalls.Load() != 2 || len(full.Photos) != 3 || full.PhotoCount != 3 {
		t.Fatalf("full searchCalls=%d poiCalls=%d photos=%d count=%d, want 2, 0, 3, 3", searchCalls.Load(), poiCalls.Load(), len(full.Photos), full.PhotoCount)
	}
}

func TestBraveUpstreamFailureReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	b := NewBrave(Config{BaseURL: srv.URL, APIKey: "k", HTTPClient: srv.Client()})
	q := url.Values{"name": {"La Playa Inn"}, "lat": {"34.41"}, "lon": {"-119.69"}, "mode": {"anonymous"}}
	if _, err := b.Get(context.Background(), EnrichPath, q); err == nil {
		t.Fatalf("expected error on Brave 500, got nil")
	}
}

func TestPickAboutTruncatesOnRuneBoundary(t *testing.T) {
	jp := strings.Repeat("渋谷カフェ", 100)
	got := pickAbout(locationHit{Description: jp})
	if len([]rune(got)) != maxAboutLen {
		t.Fatalf("rune len = %d, want %d", len([]rune(got)), maxAboutLen)
	}
	if !strings.HasPrefix(jp, got) {
		t.Fatalf("truncated string is not a valid prefix of original UTF-8 text")
	}
}

func TestPickClosestRequiresMatchingName(t *testing.T) {
	hits := []locationHit{
		{Title: "Neighbor Coffee", Coordinates: []float64{34.4102, -119.6941}},
		{Title: "La Playa Inn Santa Barbara", Coordinates: []float64{34.4094, -119.6954}},
	}
	got, ok := pickClosest(hits, "La Playa Inn", 34.4102, -119.6941)
	if !ok || got.Title != "La Playa Inn Santa Barbara" {
		t.Fatalf("pickClosest = (%q, %v), want La Playa Inn Santa Barbara", got.Title, ok)
	}
	if _, ok := pickClosest(hits[:1], "La Playa Inn", 34.4102, -119.6941); ok {
		t.Fatalf("expected non-matching nearer place to be rejected")
	}
	accentHits := []locationHit{
		{Title: "Café Réveille", Coordinates: []float64{34.4102, -119.6941}},
	}
	if got, ok := pickClosest(accentHits, "Cafe Reveille!", 34.4102, -119.6941); !ok || got.Title != "Café Réveille" {
		t.Fatalf("expected accented/punctuated name match, got (%q, %v)", got.Title, ok)
	}
	vietHits := []locationHit{
		{Title: "Phở Hòa", Coordinates: []float64{34.4102, -119.6941}},
	}
	if got, ok := pickClosest(vietHits, "Pho Hoa", 34.4102, -119.6941); !ok || got.Title != "Phở Hòa" {
		t.Fatalf("expected Vietnamese NFD match, got (%q, %v)", got.Title, ok)
	}
	if _, ok := pickClosest([]locationHit{{Title: "Palace Hotel", Coordinates: []float64{34.4102, -119.6941}}}, "Ace", 34.4102, -119.6941); ok {
		t.Fatalf("expected Ace not to match inside Palace Hotel")
	}
	exactVsPartial := []locationHit{
		{Title: "La Playa Inn Cafe", Coordinates: []float64{34.4102, -119.6941}},
		{Title: "La Playa Inn", Coordinates: []float64{34.4094, -119.6954}},
	}
	if got, ok := pickClosest(exactVsPartial, "La Playa Inn", 34.4102, -119.6941); !ok || got.Title != "La Playa Inn" {
		t.Fatalf("expected exact match to beat nearer partial match, got (%q, %v)", got.Title, ok)
	}
}

func TestAllowsOnlyEnrichPath(t *testing.T) {
	b := NewBrave(Config{})
	if !b.Allows(EnrichPath) {
		t.Fatalf("expected Allows(%q) = true", EnrichPath)
	}
	for _, p := range []string{"/", "/search", "/enrich/extra", "/../map"} {
		if b.Allows(p) {
			t.Fatalf("expected Allows(%q) = false", p)
		}
	}
}

// why: Dec 29 bug bash (chat/place-photo-count-more-than-gallery): photo_count must never promise
// more photos than the gallery can open, capping thumb at maxPhotos and matching len(photos) on full.
func TestPhotoCountCapsThumbToMaxAndMatchesScrubbedFull(t *testing.T) {
	pngBytes := makeTestPNG()
	var failP2, failAll atomic.Bool
	imgSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failAll.Load() || (failP2.Load() && strings.HasSuffix(r.URL.Path, "/p2.png")) {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(pngBytes)
	}))
	defer imgSrv.Close()

	braveSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"type":"locations","results":[{"id":"poi-1","title":"La Playa Inn","coordinates":[34.4101,-119.6901],"rating":{"ratingValue":4.8,"reviewCount":120},"thumbnail":{"src":"https://images.example/p1.png"},"pictures":{"results":[{"src":"https://images.example/p1.png"},{"src":"https://images.example/p2.png"},{"src":"https://images.example/p3.png"},{"src":"https://images.example/p4.png"},{"src":"https://images.example/p5.png"}]}}]}`))
	}))
	defer braveSrv.Close()

	b := NewBrave(Config{BaseURL: braveSrv.URL, APIKey: "k", HTTPClient: braveSrv.Client(), Images: newTestImageFetcher(t, imgSrv)})

	thumb := mustEnrich(t, b, url.Values{"name": {"La Playa Inn"}, "lat": {"34.41"}, "lon": {"-119.69"}, "mode": {"anonymous"}})
	if len(thumb.Photos) != 1 || thumb.PhotoCount != maxPhotos {
		t.Fatalf("thumb (5 Brave URLs): photos=%d photo_count=%d, want 1 and %d", len(thumb.Photos), thumb.PhotoCount, maxPhotos)
	}

	full := mustEnrich(t, b, url.Values{"name": {"La Playa Inn"}, "lat": {"34.41"}, "lon": {"-119.69"}, "mode": {"anonymous"}, "detail": {"full"}})
	if len(full.Photos) != maxPhotos || full.PhotoCount != maxPhotos {
		t.Fatalf("full (5 Brave URLs): photos=%d photo_count=%d, want %d and %d", len(full.Photos), full.PhotoCount, maxPhotos, maxPhotos)
	}

	failP2.Store(true)
	partial := mustEnrich(t, b, url.Values{"name": {"La Playa Inn"}, "lat": {"34.41"}, "lon": {"-119.69"}, "mode": {"anonymous"}, "detail": {"full"}})
	if len(partial.Photos) != 2 || partial.PhotoCount != 2 {
		t.Fatalf("full (1 scrub failed): photos=%d photo_count=%d, want 2 and 2", len(partial.Photos), partial.PhotoCount)
	}

	failAll.Store(true)
	none := mustEnrich(t, b, url.Values{"name": {"La Playa Inn"}, "lat": {"34.41"}, "lon": {"-119.69"}, "mode": {"anonymous"}})
	if len(none.Photos) != 0 || none.PhotoCount != 0 {
		t.Fatalf("thumb (all scrubs failed): photos=%d photo_count=%d, want 0 and 0", len(none.Photos), none.PhotoCount)
	}
}

type matrixPlace struct {
	label string
	name  string
	lat   string
	lon   string
	valid bool
}

func expectedMatrixKey(mode, consent, key, detail string, zdr, validPlace bool) lookup.QueryKey {
	validMode := mode == "anonymous" || mode == "private" || mode == "e2ee"
	if !validMode || !validPlace {
		return lookup.QueryInvalid{}
	}
	allowed := mode == "anonymous" || (mode == "private" && (zdr || consent == "tap" || consent == "setting")) || (mode == "e2ee" && consent == "tap")
	if !allowed || key == "" {
		return lookup.QueryBypass{}
	}
	wantDetail := "thumb"
	if detail == "full" {
		wantDetail = "full"
	}
	return lookup.QueryCache{Key: url.Values{
		"detail": {wantDetail},
		"lat":    {"34.41000"},
		"lon":    {"-119.69000"},
		"name":   {"La Playa Inn"},
	}.Encode()}
}

func checkCanonicalMatrixCase(t *testing.T, b *Brave, mode, consent, key, detail string, zdr bool, p matrixPlace) {
	t.Helper()
	q := url.Values{"name": {p.name}, "lat": {p.lat}, "lon": {p.lon}}
	if mode != "" {
		q.Set("mode", mode)
	}
	if consent != "" {
		q.Set("consent", consent)
	}
	if detail != "" {
		q.Set("detail", detail)
	}
	got := b.CanonicalKey(EnrichPath, q)
	want := expectedMatrixKey(mode, consent, key, detail, zdr, p.valid)
	if got != want {
		t.Fatalf("mode=%q zdr=%v consent=%q key=%q detail=%q place=%s: got %#v, want %#v", mode, zdr, consent, key, detail, p.label, got, want)
	}
}

func TestCanonicalKeyBoundedMatrix(t *testing.T) {
	places := []matrixPlace{
		{"valid", "La Playa Inn", "34.41", "-119.69", true},
		{"empty-name", "   ", "34.41", "-119.69", false},
		{"long-name", strings.Repeat("a", maxNameLen+1), "34.41", "-119.69", false},
		{"lat-oob", "La Playa Inn", "90.0001", "-119.69", false},
		{"lon-nan", "La Playa Inn", "34.41", "NaN", false},
	}
	for _, zdr := range []bool{false, true} {
		for _, key := range []string{"", "test-key"} {
			b := NewBrave(Config{APIKey: key, ZDR: zdr})
			checkCanonicalMatrixForBrave(t, b, key, zdr, places)
		}
	}
}

func checkCanonicalMatrixForBrave(t *testing.T, b *Brave, key string, zdr bool, places []matrixPlace) {
	t.Helper()
	for _, mode := range []string{"", "anonymous", "private", "e2ee", "unknown"} {
		for _, consent := range []string{"", "auto", "setting", "tap", "junk"} {
			for _, detail := range []string{"", "thumb", "full"} {
				for _, p := range places {
					checkCanonicalMatrixCase(t, b, mode, consent, key, detail, zdr, p)
				}
			}
		}
	}
}

func randomPlaceName(rng *rand.Rand) string {
	alphabet := []rune("abcXYZ0129 -_&=+%Café渋谷")
	n := 1 + rng.IntN(24)
	var sb strings.Builder
	for range n {
		sb.WriteRune(alphabet[rng.IntN(len(alphabet))])
	}
	trimmed := strings.TrimSpace(sb.String())
	if trimmed == "" {
		return "Cafe"
	}
	for len(trimmed) > maxNameLen {
		r := []rune(trimmed)
		trimmed = strings.TrimSpace(string(r[:len(r)-1]))
	}
	return trimmed
}

func mutateValidQuery(rng *rand.Rand, name string, lat, lon float64, detail string, zdr bool) url.Values {
	pad := func(s string) string {
		if rng.IntN(2) == 0 {
			return s
		}
		return " \t" + s + "  "
	}
	modes := []struct{ mode, consent string }{
		{"anonymous", ""},
		{"ANONYMOUS", "junk-" + fmt.Sprintf("%d", rng.IntN(9999))},
		{"private", "tap"},
		{" Private ", " TAP "},
		{"private", "setting"},
		{" Private ", " SETTING "},
		{"e2ee", "tap"},
		{"E2EE", "Tap"},
	}
	if zdr {
		modes = append(modes, struct{ mode, consent string }{"private", "auto"})
	}
	pick := modes[rng.IntN(len(modes))]
	latJitter := lat + (rng.Float64()-0.5)*1e-6
	lonJitter := lon + (rng.Float64()-0.5)*1e-6
	if latJitter > 90 {
		latJitter = 90
	} else if latJitter < -90 {
		latJitter = -90
	}
	if lonJitter > 180 {
		lonJitter = 180
	} else if lonJitter < -180 {
		lonJitter = -180
	}
	rawDetail := detail
	if detail == "full" {
		if rng.IntN(2) == 0 {
			rawDetail = " FULL "
		}
	} else {
		opts := []string{"", "thumb", "THUMB", "other-" + fmt.Sprintf("%d", rng.IntN(99))}
		rawDetail = opts[rng.IntN(len(opts))]
	}
	q := url.Values{
		"name": {pad(name)},
		"lat":  {fmt.Sprintf("%.9f", latJitter)},
		"lon":  {fmt.Sprintf("%.9f", lonJitter)},
		"mode": {pad(pick.mode)},
	}
	if pick.consent != "" {
		q.Set("consent", pick.consent)
	}
	if rawDetail != "" {
		q.Set("detail", rawDetail)
	}
	if rng.IntN(2) == 0 {
		q.Add("name", "ignored-dup")
		q.Add("lat", "0")
		q.Add("mode", "invalid")
	}
	for range rng.IntN(6) {
		q.Add(fmt.Sprintf("junk_%d", rng.IntN(10000)), fmt.Sprintf("val_%d", rng.IntN(10000)))
	}
	return q
}

func TestCanonicalKeySeededEquivalence(t *testing.T) {
	rng := rand.New(rand.NewPCG(20261230, 11331))
	for i := range 500 {
		zdr := i%2 == 0
		b := NewBrave(Config{APIKey: "test-key", ZDR: zdr})
		name := randomPlaceName(rng)
		latBucket := float64(rng.IntN(18_000_001)-9_000_000) / 1e5
		lonBucket := float64(rng.IntN(36_000_001)-18_000_000) / 1e5
		if i < 4 {
			latBucket, lonBucket = 0, 0
		}
		detail := "thumb"
		if i%3 == 0 {
			detail = "full"
		}
		q1 := mutateValidQuery(rng, name, latBucket, lonBucket, detail, zdr)
		q2 := mutateValidQuery(rng, name, latBucket, lonBucket, detail, zdr)
		k1 := b.CanonicalKey(EnrichPath, q1)
		k2 := b.CanonicalKey(EnrichPath, q2)
		wantLat := fmt.Sprintf("%.5f", latBucket)
		if wantLat == "-0.00000" {
			wantLat = "0.00000"
		}
		wantLon := fmt.Sprintf("%.5f", lonBucket)
		if wantLon == "-0.00000" {
			wantLon = "0.00000"
		}
		want := lookup.QueryCache{Key: url.Values{
			"detail": {detail},
			"lat":    {wantLat},
			"lon":    {wantLon},
			"name":   {name},
		}.Encode()}
		if k1 != want || k2 != want {
			t.Fatalf("case %d: k1=%#v k2=%#v want=%#v", i, k1, k2, want)
		}
	}
	b := NewBrave(Config{APIKey: "test-key"})
	negZero := b.CanonicalKey(EnrichPath, url.Values{"name": {"Zero"}, "lat": {"-0.000001"}, "lon": {"-0.0"}, "mode": {"anonymous"}})
	posZero := b.CanonicalKey(EnrichPath, url.Values{"name": {"Zero"}, "lat": {"0.000001"}, "lon": {"+0.0"}, "mode": {"anonymous"}})
	if negZero != posZero {
		t.Fatalf("negZero=%#v != posZero=%#v", negZero, posZero)
	}
}
