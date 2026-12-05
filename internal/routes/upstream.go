package routes

import (
	"crypto/hpke"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"

	"morse/backend/internal/attester"
	"morse/backend/internal/baseurl"
	"morse/backend/internal/catalog"
)

var providerNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

func (c common) upstream(tier catalog.Tier) (Upstream, error) {
	vendor, err := parseAttester(c.Attester, tier)
	if err != nil {
		return nil, err
	}
	if vendor == nil {
		provider, err := ParseProvider(c.Provider)
		if err != nil {
			return nil, err
		}
		return Vendor{Provider: provider}, nil
	}
	if c.Provider != "" {
		return nil, fmt.Errorf("is tier %s, so attester %s serves it and it takes no provider", tier, vendor)
	}
	return Attested{Attester: vendor}, nil
}

// why: a Morse-hosted gateway off this machine sits behind an edge that ends TLS and would read an unsealed chat, so
// only one on a loopback host, reached without crossing a network, may go unpinned.
func (c common) ehbpKey(up Upstream, base *url.URL) ([]byte, error) {
	hosted := up == (Vendor{Provider: ProviderMorseHosted})
	if c.EHBPKey == "" {
		if hosted && !baseurl.IsLoopback(base.Hostname()) {
			return nil, fmt.Errorf("is a %s endpoint on %s with no ehbp_key; pin the host's X-Wing public key so the edge in front of it relays only sealed chats", ProviderMorseHosted, base.Hostname())
		}
		return nil, nil
	}
	if !hosted {
		return nil, fmt.Errorf("names ehbp_key, which only a %s endpoint takes", ProviderMorseHosted)
	}
	key, err := hex.DecodeString(c.EHBPKey)
	if err == nil && hex.EncodeToString(key) != c.EHBPKey {
		err = errors.New("capital letters")
	}
	if err == nil {
		_, err = hpke.MLKEM768X25519().NewPublicKey(key)
	}
	if err != nil {
		return nil, fmt.Errorf("has an ehbp_key that is not the host's X-Wing public key in 2432 lowercase hexadecimal characters: %w", err)
	}
	return key, nil
}

func (c common) checkProviderName(up Upstream) error {
	switch {
	case c.ProviderName == "":
		return errors.New("has no provider_name; set it to the lowercase name a customer knows the provider by, such as deepinfra, and an attested route's is its attester")
	case !providerNamePattern.MatchString(c.ProviderName):
		return fmt.Errorf("has provider_name %q; a provider name is lowercase letters, digits, and hyphens", c.ProviderName)
	}
	if a, attested := up.(Attested); attested && c.ProviderName != a.Attester.Name {
		return fmt.Errorf("has provider_name %q but attester %s; an attested route's provider_name is its attester", c.ProviderName, a.Attester.Name)
	}
	return nil
}

func parseAttester(raw string, tier catalog.Tier) (*attester.Vendor, error) {
	switch {
	case !tier.Attested() && raw != "":
		return nil, fmt.Errorf("is tier %s and takes no attester", tier)
	case !tier.Attested():
		return nil, nil
	case raw == "":
		return nil, fmt.Errorf("is tier %s and must name its attester, one of %v", tier, attester.Vendors())
	}
	return attester.Parse(raw)
}

func oneAttesterPerHost(routes []Route) error {
	type gate struct {
		model    string
		attester *attester.Vendor
	}
	named := map[string]gate{}
	for _, rt := range routes {
		for _, rt := range rt.Upstreams() {
			up, attested := rt.Upstream.(Attested)
			if !attested {
				continue
			}
			if first, ok := named[rt.Host]; ok && first.attester != up.Attester {
				return fmt.Errorf("routes %q and %q share host %s but name attesters %s and %s; one host has one attestation gate", first.model, rt.Model, rt.Host, first.attester, up.Attester)
			}
			named[rt.Host] = gate{rt.Model, up.Attester}
		}
	}
	return nil
}

func checkBaseURL(raw string, tier catalog.Tier) (*url.URL, error) {
	u, err := baseurl.Parse("base_url", "https://api.deepinfra.com", raw)
	if err != nil {
		return nil, err
	}
	if tier.Attested() && u.Scheme != "https" {
		return nil, fmt.Errorf("is tier %s and needs an https base_url", tier)
	}
	return u, nil
}
