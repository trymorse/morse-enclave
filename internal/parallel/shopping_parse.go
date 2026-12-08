package parallel

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"morse/backend/internal/web"
)

type shoppingOffer struct {
	URL      string   `json:"url"`
	Merchant *string  `json:"merchant"`
	Price    *float64 `json:"price"`
	Currency *string  `json:"currency"`
}

type shoppingResult struct {
	URL           string          `json:"url"`
	Title         string          `json:"title"`
	Description   *string         `json:"description"`
	Merchant      *string         `json:"merchant"`
	Brand         *string         `json:"brand"`
	Price         *float64        `json:"price"`
	Currency      *string         `json:"currency"`
	OriginalPrice *float64        `json:"original_price"`
	Rating        *float64        `json:"rating"`
	ReviewCount   *int64          `json:"review_count"`
	ImageURL      *string         `json:"image_url"`
	Availability  *string         `json:"availability"`
	Offers        []shoppingOffer `json:"offers"`
}

type Listing struct {
	Product  web.Product
	ImageURL string
}

func ParseShopping(body []byte, now time.Time) ([]Listing, bool) {
	var got struct {
		Results *[]shoppingResult `json:"results"`
	}
	if json.Unmarshal(body, &got) != nil || got.Results == nil {
		return nil, false
	}
	return productsOf(*got.Results, now), true
}

var minorUnits = func() map[string]int {
	m := map[string]int{}
	for _, c := range strings.Fields("BIF CLP DJF GNF ISK JPY KMF KRW PYG RWF UGX UYI VND VUV XAF XOF XPF") {
		m[c] = 0
	}
	for _, c := range strings.Fields("BHD IQD JOD KWD LYD OMR TND") {
		m[c] = 3
	}
	return m
}()

func formatMoney(m web.Money) string {
	digits, ok := minorUnits[m.Currency]
	if !ok {
		digits = 2
	}
	scale := int64(math.Pow10(digits))
	if digits == 0 {
		return fmt.Sprintf("%d %s", m.Minor, m.Currency)
	}
	return fmt.Sprintf("%d.%0*d %s", m.Minor/scale, digits, m.Minor%scale, m.Currency)
}

func moneyOf(price *float64, currency *string) *web.Money {
	if price == nil || currency == nil {
		return nil
	}
	code := strings.ToUpper(strings.TrimSpace(*currency))
	if len(code) != 3 || strings.IndexFunc(code, func(r rune) bool { return r < 'A' || r > 'Z' }) >= 0 {
		return nil
	}
	if math.IsNaN(*price) || math.IsInf(*price, 0) || *price < 0 || *price > web.MaxPriceMajor {
		return nil
	}
	digits, ok := minorUnits[code]
	if !ok {
		digits = 2
	}
	return &web.Money{Minor: int64(math.Round(*price * math.Pow10(digits))), Currency: code}
}

func oneLine(s string, max int) string {
	s, _ = web.Clip(joinLine(s), max)
	return strings.TrimRight(s, " ")
}

func joinLine(s string) string {
	var out strings.Builder
	pending := false
	for _, c := range s {
		if unicode.IsControl(c) || unicode.IsSpace(c) || c == '\ufeff' {
			pending = true
			continue
		}
		if pending && out.Len() > 0 {
			out.WriteByte(' ')
		}
		pending = false
		out.WriteRune(c)
	}
	return out.String()
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

var trackingParams = []string{
	"gclid", "gclsrc", "dclid", "gbraid", "wbraid", "fbclid", "msclkid", "yclid", "twclid", "ttclid", "igshid", "srsltid",
	"mc_cid", "mc_eid", "_ga", "_gl", "irclickid", "irgwc", "clickid", "cjevent", "cjdata", "awc", "sscid", "_ss", "ref",
	"ref_", "tag", "linkcode", "aff", "affid", "affiliate", "aff_id", "affiliate_id", "subid", "ranmid", "raneaid", "ransiteid", "clkid", "gad_source", "gad_campaignid",
}

func tracking(name string) bool {
	name = strings.ToLower(name)
	return strings.HasPrefix(name, "utm_") || strings.HasPrefix(name, "pk_") || strings.HasPrefix(name, "mtm_") || strings.HasPrefix(name, "aff") || slices.Contains(trackingParams, name)
}

func linkOf(raw string) (link, domain string, ok bool) {
	if raw == "" || len(raw) > 2048 || strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return "", "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Hostname() == "" {
		return "", "", false
	}
	q := u.Query()
	for name := range q {
		if tracking(name) {
			q.Del(name)
		}
	}
	u.RawQuery = q.Encode()
	u.Fragment = ""
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	return u.String(), strings.TrimPrefix(host, "www."), true
}

func offerOf(rawURL string, merchant *string, price *float64, currency *string, original *float64, available *bool) (web.Offer, bool) {
	link, domain, ok := linkOf(rawURL)
	if !ok {
		return web.Offer{}, false
	}
	name := oneLine(deref(merchant), 100)
	if name == "" {
		name = domain
	}
	o := web.Offer{Shop: web.Shop{Name: name, Domain: domain}, URL: link, Price: moneyOf(price, currency), Available: available}
	if o.Price != nil && original != nil {
		if was := moneyOf(original, currency); was != nil && was.Minor > o.Price.Minor {
			o.OriginalPrice = was
		}
	}
	return o, true
}

func availableOf(s *string) *bool {
	var v bool
	switch deref(s) {
	case "in_stock":
		v = true
	case "out_of_stock":
		v = false
	default:
		// why: a preorder is neither in stock nor out of it, and the record has no third state, so the stock stays unknown.
		return nil
	}
	return &v
}

func productsOf(results []shoppingResult, now time.Time) []Listing {
	var out []Listing
	seen := map[string]bool{}
	for _, r := range results {
		if len(out) == web.MaxProducts {
			break
		}
		fullName := joinLine(r.Title)
		name := oneLine(r.Title, web.MaxProductNameChars)
		first, ok := offerOf(r.URL, r.Merchant, r.Price, r.Currency, r.OriginalPrice, availableOf(r.Availability))
		fullDescription := joinLine(deref(r.Description))
		description := oneLine(deref(r.Description), web.MaxProductDescChars)
		// why: one page may list two variants under different titles; only an exact repeat is a duplicate, so a competing result stays for the matcher to refuse a tie.
		// why: the key reads the text before the display clip, so two listings that differ only beyond the clip stay two cards.
		brand := oneLine(deref(r.Brand), 100)
		key := first.URL + "\x00" + fullName + "\x00" + fullDescription + "\x00" + strings.ToLower(joinLine(deref(r.Brand)))
		if name == "" || !ok || seen[key] {
			continue
		}
		seen[key] = true
		// why: nothing in one record says whether another record of the same page and title is the same variant (a soft and a firm sole, a colour and a fit), so its words are part of its id: an uncertain listing stays its own card, and a reworded one may take a second slot, which is better than one product replacing another.
		id := idOf(key)
		p := web.Product{
			ID: id, Name: name, Brand: brand, Description: description,
			Offers: []web.Offer{first}, ReadAt: now.UnixMilli(),
		}
		for _, o := range r.Offers {
			if len(p.Offers) == web.MaxOffers {
				break
			}
			currency := o.Currency
			if currency == nil {
				currency = r.Currency
			}
			offer, ok := offerOf(o.URL, o.Merchant, o.Price, currency, nil, nil)
			if !ok || slices.ContainsFunc(p.Offers, func(have web.Offer) bool { return have.URL == offer.URL || have.Shop.Domain == offer.Shop.Domain }) {
				continue
			}
			p.Offers = append(p.Offers, offer)
		}
		if r.Rating != nil && r.ReviewCount != nil && !math.IsNaN(*r.Rating) && *r.Rating > 0 && *r.Rating <= 5 && *r.ReviewCount > 0 {
			p.Rating = &web.Rating{Value: math.Round(*r.Rating*10) / 10, Count: *r.ReviewCount, Shop: first.Shop.Name}
		}
		c := Listing{Product: p}
		if r.ImageURL != nil {
			c.ImageURL = *r.ImageURL
		}
		out = append(out, c)
	}
	return out
}

func idOf(link string) string {
	sum := sha256.Sum256([]byte(link))
	return "p-" + hex.EncodeToString(sum[:8])
}
