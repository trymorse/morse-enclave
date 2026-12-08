package web

import (
	"encoding/json"
	"math"
	"regexp"

	"morse/backend/internal/strictjson"
)

const (
	MaxIDChars          = 200
	MaxProducts         = 6
	MaxOffers           = 5
	MaxProductNameChars = 200
	MaxProductDescChars = 300
	MaxPriceMajor       = 10_000_000
)

var countryCode = regexp.MustCompile(`^[A-Z]{2}$`)

type Money struct {
	Minor    int64  `json:"minor"`
	Currency string `json:"currency"`
}

type ProductImage struct {
	Data string `json:"data"`
	Alt  string `json:"alt"`
}

type Shop struct {
	Name   string `json:"name"`
	Domain string `json:"domain"`
}

type Rating struct {
	Value float64 `json:"value"`
	Count int64   `json:"count"`
	Shop  string  `json:"shop"`
}

type Offer struct {
	Shop          Shop   `json:"shop"`
	URL           string `json:"url"`
	Price         *Money `json:"price,omitempty"`
	OriginalPrice *Money `json:"original_price,omitempty"`
	Available     *bool  `json:"available,omitempty"`
}

type Product struct {
	ID          string        `json:"id"`
	Name        string        `json:"name"`
	Brand       string        `json:"brand,omitempty"`
	Description string        `json:"description,omitempty"`
	Image       *ProductImage `json:"image,omitempty"`
	Rating      *Rating       `json:"rating,omitempty"`
	Offers      []Offer       `json:"offers"`
	ReadAt      int64         `json:"read_at"`
}

func (rs *Results) AddProduct(p Product) {
	if len(rs.products) == MaxProducts {
		return
	}
	rs.products = append(rs.products, p)
}

func (rs Results) Products() []Product { return append([]Product(nil), rs.products...) }

func maxPriceOf(fields map[string]json.RawMessage) (maxPrice float64, err error) {
	if raw, ok := fields["max_price"]; ok {
		if json.Unmarshal(raw, &maxPrice) != nil || math.IsNaN(maxPrice) || maxPrice <= 0 || maxPrice > MaxPriceMajor {
			return 0, strictjson.Invalid("max_price must be a number above 0.")
		}
	}
	return maxPrice, nil
}
