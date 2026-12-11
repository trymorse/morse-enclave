package attester_test

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"morse/backend/internal/attester"
)

func TestSeededVendorLookup(t *testing.T) {
	rng := rand.New(rand.NewPCG(4272, 100))
	vendors := attester.Vendors()
	if len(vendors) == 0 {
		t.Fatal("Vendors() returned empty list")
	}
	for i := range 24 {
		v := vendors[rng.IntN(len(vendors))]
		got, err := attester.Parse(v.Name)
		if err != nil || got != v {
			t.Fatalf("seed %d: Parse(%q) = %v, %v; want %v", i, v.Name, got, err, v)
		}
		if _, err := attester.Parse(fmt.Sprintf("unknown-%d", rng.IntN(10000))); !errors.Is(err, attester.ErrUnknown) {
			t.Fatalf("seed %d: Parse(unknown) err = %v, want ErrUnknown", i, err)
		}
	}
}

func TestSeededGatewayURLParser(t *testing.T) {
	rng := rand.New(rand.NewPCG(4272, 101))
	vendors := attester.Vendors()
	schemes := []string{"https", "http", "ftp", ""}
	hosts := []string{"127.0.0.1", "localhost", "inference.phala.com", "gateway.example"}
	suffixes := []string{"", "/", "?q=1", "#frag"}

	for i := range 48 {
		v := vendors[rng.IntN(len(vendors))]
		scheme := schemes[rng.IntN(len(schemes))]
		host := hosts[rng.IntN(len(hosts))]
		withUser := rng.IntN(4) == 0
		suffix := suffixes[rng.IntN(len(suffixes))]
		raw := buildGatewayURL(scheme, host, suffix, withUser)
		isLoopback := host == "127.0.0.1" || host == "localhost"
		wantOK := (scheme == "https" || (scheme == "http" && isLoopback)) && !withUser && (suffix == "" || suffix == "/")
		up, err := v.At(raw)
		if wantOK && (err != nil || up.Host != host) {
			t.Fatalf("seed %d: At(%q) = %+v, %v; want host %q", i, raw, up, err, host)
		}
		if !wantOK && (err == nil || !strings.HasPrefix(err.Error(), "gateway must")) {
			t.Fatalf("seed %d: At(%q) = %+v, %v; want gateway rule refusal", i, raw, up, err)
		}
	}
}

func buildGatewayURL(scheme, host, suffix string, withUser bool) string {
	if scheme == "" {
		return host + suffix
	}
	if withUser {
		return scheme + "://u:p@" + host + suffix
	}
	return scheme + "://" + host + suffix
}
