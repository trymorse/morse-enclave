package placephotos

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"golang.org/x/text/unicode/norm"
	"morse/backend/internal/lookup"
	"morse/backend/internal/productimage"
	"morse/backend/internal/upstream"
)

const (
	EnrichPath   = "/enrich"
	DefaultBase  = "https://api.search.brave.com"
	maxReplySize = 2 << 20
	maxPhotos    = 3
	maxAmenities = 12
	maxAboutLen  = 360
	maxNameLen   = 160
	maxMatchKm   = 0.5
)

type Photo struct {
	URL     string `json:"url"`
	Thumb   string `json:"thumb,omitempty"`
	Alt     string `json:"alt,omitempty"`
	Caption string `json:"caption,omitempty"`
	Source  string `json:"source"`
}

type Rating struct {
	Score float64 `json:"score"`
	Count int     `json:"count"`
}

type Enrichment struct {
	Source      string   `json:"source"`
	ZDR         bool     `json:"zdr"`
	RequiresZDR bool     `json:"requires_zdr,omitempty"`
	Photos      []Photo  `json:"photos"`
	PhotoCount  int      `json:"photo_count,omitempty"`
	Rating      *Rating  `json:"rating,omitempty"`
	PriceTier   string   `json:"price_tier,omitempty"`
	About       string   `json:"about,omitempty"`
	Amenities   []string `json:"amenities,omitempty"`
}

type Config struct {
	BaseURL    string
	APIKey     string
	ZDR        bool
	HTTPClient *http.Client
	Images     *productimage.Fetcher
}

type Brave struct {
	endpoint upstream.Endpoint
	apiKey   string
	zdr      bool
	images   *productimage.Fetcher
}

func NewBrave(cfg Config) *Brave {
	base := strings.TrimRight(cfg.BaseURL, "/")
	if base == "" {
		base = DefaultBase
	}
	client := cfg.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	images := cfg.Images
	if images == nil {
		images = productimage.New()
	}
	headers := http.Header{
		"Accept":               {"application/json"},
		"X-Subscription-Token": {cfg.APIKey},
		"User-Agent":           {"Morse/1.0 (https://trymorse.ai; hello@trymorse.ai)"},
	}
	return &Brave{
		endpoint: upstream.Endpoint{BaseURL: base, Auth: headers, HTTP: client},
		apiKey:   cfg.APIKey,
		zdr:      cfg.ZDR,
		images:   images,
	}
}

func (b *Brave) Allows(path string) bool   { return path == EnrichPath }
func (b *Brave) ContentType(string) string { return "application/json" }

//sumtype:decl
type queryPlan interface{ isQueryPlan() }

type invalidPlan struct{}

type localPlan struct{ reply Enrichment }

type upstreamPlan struct {
	req enrichReq
	key string
}

func (invalidPlan) isQueryPlan()  {}
func (localPlan) isQueryPlan()    {}
func (upstreamPlan) isQueryPlan() {}

func (b *Brave) CanonicalKey(path string, query url.Values) lookup.QueryKey {
	switch p := b.classify(path, query).(type) {
	case invalidPlan:
		return lookup.QueryInvalid{}
	case localPlan:
		return lookup.QueryBypass{}
	case upstreamPlan:
		return lookup.QueryCache{Key: p.key}
	}
	panic("placephotos: unreachable queryPlan")
}

func (b *Brave) Get(ctx context.Context, path string, query url.Values) ([]byte, error) {
	switch p := b.classify(path, query).(type) {
	case invalidPlan:
		return marshal(Enrichment{Source: "open", ZDR: b.zdr, Photos: []Photo{}})
	case localPlan:
		return marshal(p.reply)
	case upstreamPlan:
		out, err := b.enrich(ctx, p.req)
		if err != nil {
			return nil, err
		}
		return marshal(out)
	}
	panic("placephotos: unreachable queryPlan")
}

func (b *Brave) classify(path string, query url.Values) queryPlan {
	if path != EnrichPath {
		return invalidPlan{}
	}
	mode := strings.ToLower(strings.TrimSpace(query.Get("mode")))
	switch mode {
	case "anonymous", "private", "e2ee":
	default:
		return invalidPlan{}
	}
	place, ok := parsePlaceQuery(query)
	if !ok {
		return invalidPlan{}
	}
	consent := strings.ToLower(strings.TrimSpace(query.Get("consent")))
	if mode == "e2ee" && consent != "tap" {
		return localPlan{reply: Enrichment{Source: "open", ZDR: b.zdr, Photos: []Photo{}}}
	}
	if mode == "private" && !b.zdr && consent != "tap" && consent != "setting" {
		return localPlan{reply: Enrichment{Source: "open", ZDR: false, RequiresZDR: true, Photos: []Photo{}}}
	}
	if b.apiKey == "" {
		return localPlan{reply: Enrichment{Source: "open", ZDR: b.zdr, Photos: []Photo{}}}
	}
	full := strings.EqualFold(strings.TrimSpace(query.Get("detail")), "full")
	req := enrichReq{
		name:    place.name,
		lat:     place.lat,
		lon:     place.lon,
		latText: place.latText,
		lonText: place.lonText,
		full:    full,
	}
	return upstreamPlan{req: req, key: canonicalQuery(req)}
}

type parsedPlace struct {
	name    string
	lat     float64
	lon     float64
	latText string
	lonText string
}

type enrichReq struct {
	name    string
	lat     float64
	lon     float64
	latText string
	lonText string
	full    bool
}

func canonicalQuery(req enrichReq) string {
	detail := "thumb"
	if req.full {
		detail = "full"
	}
	return url.Values{
		"detail": {detail},
		"lat":    {req.latText},
		"lon":    {req.lonText},
		"name":   {req.name},
	}.Encode()
}

func formatCoord(v float64) string {
	s := fmt.Sprintf("%.5f", v)
	if s == "-0.00000" {
		return "0.00000"
	}
	return s
}

func parseCoord(raw string, limit float64) (float64, string, bool) {
	if strings.ContainsAny(raw, "_xXpP") {
		return 0, "", false
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || math.Abs(v) > limit {
		return 0, "", false
	}
	text := formatCoord(v)
	if rounded, err := strconv.ParseFloat(text, 64); err == nil {
		v = rounded
	}
	return v, text, true
}

func parsePlaceQuery(query url.Values) (parsedPlace, bool) {
	name := strings.TrimSpace(query.Get("name"))
	if name == "" || len(name) > maxNameLen {
		return parsedPlace{}, false
	}
	lat, latText, ok1 := parseCoord(query.Get("lat"), 90)
	lon, lonText, ok2 := parseCoord(query.Get("lon"), 180)
	if !ok1 || !ok2 {
		return parsedPlace{}, false
	}
	return parsedPlace{name: name, lat: lat, lon: lon, latText: latText, lonText: lonText}, true
}

type searchResponse struct {
	Results []locationHit `json:"results"`
}

type locationHit struct {
	Title       string      `json:"title"`
	Coordinates []float64   `json:"coordinates"`
	Description string      `json:"description"`
	PriceRange  string      `json:"price_range"`
	Rating      *braveScore `json:"rating"`
	Thumbnail   *bravePic   `json:"thumbnail"`
	Pictures    *bravePics  `json:"pictures"`
}

type braveScore struct {
	RatingValue float64 `json:"ratingValue"`
	ReviewCount int     `json:"reviewCount"`
}

type bravePic struct {
	Src string `json:"src"`
}

type bravePics struct {
	Results []bravePic `json:"results"`
}

func (b *Brave) enrich(ctx context.Context, req enrichReq) (Enrichment, error) {
	searchParams := url.Values{
		"q":         {req.name},
		"latitude":  {req.latText},
		"longitude": {req.lonText},
		"radius":    {"1000"},
	}
	var found searchResponse
	if _, err := b.endpoint.JSON(ctx, upstream.Request{
		Method: http.MethodGet,
		Path:   "/res/v1/local/place_search?" + searchParams.Encode(),
	}, &found, maxReplySize); err != nil {
		return Enrichment{}, err
	}
	hit, ok := pickClosest(found.Results, req.name, req.lat, req.lon)
	if !ok {
		return Enrichment{Source: "open", ZDR: b.zdr, Photos: []Photo{}}, nil
	}
	return b.assemble(ctx, req.name, hit, req.full), nil
}

func normalizePlaceName(raw string) string {
	var b strings.Builder
	space := false
	for _, r := range norm.NFD.String(strings.ToLower(raw)) {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if space && b.Len() > 0 {
				b.WriteByte(' ')
			}
			b.WriteRune(r)
			space = false
		} else {
			space = true
		}
	}
	return b.String()
}

func placeNameMatchRank(query, title string) int {
	q := normalizePlaceName(query)
	t := normalizePlaceName(title)
	if q == "" || t == "" {
		return 0
	}
	if q == t {
		return 2
	}
	if strings.Contains(" "+t+" ", " "+q+" ") || strings.Contains(" "+q+" ", " "+t+" ") {
		return 1
	}
	return 0
}

func pickClosest(hits []locationHit, name string, lat, lon float64) (locationHit, bool) {
	bestRank := 0
	bestDist := maxMatchKm
	var best locationHit
	for _, h := range hits {
		if len(h.Coordinates) != 2 {
			continue
		}
		rank := placeNameMatchRank(name, h.Title)
		if rank == 0 {
			continue
		}
		d := distanceKm(lat, lon, h.Coordinates[0], h.Coordinates[1])
		if d > maxMatchKm {
			continue
		}
		if rank > bestRank || (rank == bestRank && d < bestDist) {
			bestRank, bestDist, best = rank, d, h
		}
	}
	return best, bestRank > 0
}

func (b *Brave) assemble(ctx context.Context, name string, hit locationHit, full bool) Enrichment {
	limit := 1
	if full {
		limit = maxPhotos
	}
	links, total := collectPhotoLinks(hit, limit)
	photos := b.scrubPhotos(ctx, name, links, full)
	photoCount := len(photos)
	if !full && len(photos) > 0 {
		photoCount = min(total, maxPhotos)
	}
	out := Enrichment{
		Source:     "brave",
		ZDR:        b.zdr,
		Photos:     photos,
		PhotoCount: photoCount,
		Rating:     pickRating(hit),
		PriceTier:  pickPrice(hit),
		About:      pickAbout(hit),
	}
	if len(photos) == 0 && out.Rating == nil && out.PriceTier == "" && out.About == "" {
		out.Source = "open"
		out.PhotoCount = 0
	}
	return out
}

func collectPhotoLinks(hit locationHit, limit int) ([]string, int) {
	seen := make(map[string]struct{})
	var all []string
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if _, dup := seen[raw]; dup {
			return
		}
		seen[raw] = struct{}{}
		all = append(all, raw)
	}
	if hit.Pictures != nil {
		for _, p := range hit.Pictures.Results {
			add(p.Src)
		}
	}
	if hit.Thumbnail != nil {
		add(hit.Thumbnail.Src)
	}
	if len(all) <= limit {
		return all, len(all)
	}
	return all[:limit], len(all)
}

func (b *Brave) fetchSlot(ctx context.Context, idx int, name, raw string) *Photo {
	if idx == 0 {
		pair, ok := b.images.FetchPair(ctx, raw)
		if !ok {
			return nil
		}
		return &Photo{URL: pair.Hero, Thumb: pair.Thumb, Alt: name, Source: "brave"}
	}
	hero, ok := b.images.FetchPreset(ctx, raw, productimage.HeroPreset)
	if !ok {
		return nil
	}
	return &Photo{URL: hero, Alt: name, Source: "brave"}
}

func (b *Brave) scrubPhotos(ctx context.Context, name string, links []string, full bool) []Photo {
	if len(links) == 0 {
		return []Photo{}
	}
	if !full {
		if thumb, ok := b.images.FetchPreset(ctx, links[0], productimage.ThumbPreset); ok {
			return []Photo{{URL: thumb, Thumb: thumb, Alt: name, Source: "brave"}}
		}
		return []Photo{}
	}
	slots := make([]*Photo, len(links))
	var wg sync.WaitGroup
	for i, link := range links {
		wg.Add(1)
		go func(idx int, raw string) {
			defer wg.Done()
			slots[idx] = b.fetchSlot(ctx, idx, name, raw)
		}(i, link)
	}
	wg.Wait()
	out := make([]Photo, 0, len(links))
	for _, p := range slots {
		if p != nil {
			out = append(out, *p)
		}
	}
	return out
}

func pickRating(hit locationHit) *Rating {
	src := hit.Rating
	if src == nil || src.RatingValue <= 0 || src.RatingValue > 5 || src.ReviewCount < 0 {
		return nil
	}
	return &Rating{Score: math.Round(src.RatingValue*10) / 10, Count: src.ReviewCount}
}

func pickPrice(hit locationHit) string {
	raw := strings.TrimSpace(hit.PriceRange)
	switch raw {
	case "$", "$$", "$$$", "$$$$":
		return raw
	default:
		return ""
	}
}

func pickAbout(hit locationHit) string {
	raw := strings.TrimSpace(hit.Description)
	runes := []rune(raw)
	if len(runes) > maxAboutLen {
		raw = strings.TrimSpace(string(runes[:maxAboutLen]))
	}
	return raw
}

func distanceKm(lat1, lon1, lat2, lon2 float64) float64 {
	const rad = math.Pi / 180
	dLat := (lat2 - lat1) * rad
	dLon := (lon2 - lon1) * rad
	a := math.Sin(dLat/2)*math.Sin(dLat/2) + math.Cos(lat1*rad)*math.Cos(lat2*rad)*math.Sin(dLon/2)*math.Sin(dLon/2)
	return 2 * 6371 * math.Asin(math.Min(1, math.Sqrt(a)))
}

func marshal(v Enrichment) ([]byte, error) {
	return json.Marshal(v)
}
