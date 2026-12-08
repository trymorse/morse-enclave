package parallel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"morse/backend/internal/jsonx"
	"morse/backend/internal/productimage"
	"morse/backend/internal/upstream"
	"morse/backend/internal/web"
)

const (
	shoppingPath       = "/v1/shopping/search"
	shoppingTimeout    = 25 * time.Second
	shoppingAsk        = 20
	maxShoppingQueries = 5
)

type Pictures interface {
	Fetch(ctx context.Context, link string) (string, bool)
}

type Shopping struct {
	client
	Timeout  time.Duration
	Now      func() time.Time
	pictures Pictures
}

func NewShopping(baseURL, apiKey string, httpClient *http.Client, pictures Pictures) *Shopping {
	return &Shopping{client: newClient(baseURL, apiKey, httpClient, webErrors), Timeout: shoppingTimeout, Now: time.Now, pictures: pictures}
}

type shoppingSettings struct {
	Location   string `json:"location,omitempty"`
	MaxResults int    `json:"max_results"`
}

type shoppingRequest struct {
	SearchQueries    []string         `json:"search_queries"`
	MaxPrice         float64          `json:"max_price,omitempty"`
	AdvancedSettings shoppingSettings `json:"advanced_settings"`
}

func (s *Shopping) Search(ctx context.Context, req *web.SearchRequest) (web.Results, error) {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	queries := req.Queries()
	if len(queries) > maxShoppingQueries {
		queries = queries[:maxShoppingQueries]
	}
	body := shoppingRequest{SearchQueries: queries, MaxPrice: req.MaxPrice(), AdvancedSettings: shoppingSettings{Location: strings.ToLower(req.Country()), MaxResults: shoppingAsk}}
	var raw json.RawMessage
	if err := s.call(ctx, upstream.Request{Method: http.MethodPost, Path: shoppingPath, Body: jsonx.Encode(body)}, &raw); err != nil {
		return web.Results{}, err
	}
	found, ok := ParseShopping(raw, s.Now())
	if !ok {
		return web.Results{}, web.ErrUpstream
	}
	s.addPictures(ctx, found)
	var out web.Results
	for _, c := range found {
		title := c.Product.Name
		out.Add(c.Product.Offers[0].URL, &title, nil, []string{excerpt(c.Product)})
		out.AddProduct(c.Product)
	}
	return out, nil
}

func (s *Shopping) addPictures(ctx context.Context, found []Listing) {
	var wg sync.WaitGroup
	for i := range found {
		if i == productimage.MaxCount {
			break
		}
		if found[i].ImageURL == "" {
			continue
		}
		wg.Add(1)
		go func(c *Listing) {
			defer wg.Done()
			if data, ok := s.pictures.Fetch(ctx, c.ImageURL); ok {
				c.Product.Image = &web.ProductImage{Data: data, Alt: c.Product.Name}
			}
		}(&found[i])
	}
	wg.Wait()
}

func excerpt(p web.Product) string {
	first := p.Offers[0]
	line := p.Name
	if first.Price != nil {
		line += ", " + formatMoney(*first.Price)
	}
	line += ", at " + first.Shop.Name
	if n := len(p.Offers); n > 1 {
		line += fmt.Sprintf(" and %d more shops", n-1)
	}
	if p.Description != "" {
		line += ". " + p.Description
	}
	return line
}
