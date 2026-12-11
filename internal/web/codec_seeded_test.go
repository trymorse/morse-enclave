package web

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"testing"
)

func TestWebRequestAndResponseCodecSeeded(t *testing.T) {
	for seed := uint64(1); seed <= 32; seed++ {
		rng := rand.New(rand.NewPCG(seed, 0x9e3779b97f4a7c15))
		q := fmt.Sprintf("query-%d", seed)
		dom := fmt.Sprintf("sub%d.example.com", rng.IntN(100))
		sr, err := ParseSearchRequest(strings.NewReader(fmt.Sprintf(
			`{"model":"web-search","queries":[%q],"objective":"find info","domains":[%q]}`, q, dom,
		)))
		if err != nil {
			t.Fatalf("seed %d: ParseSearchRequest valid: %v", seed, err)
		}
		if !strings.Contains(sr.String(), "web.SearchRequest(") || sr.GoString() != sr.String() {
			t.Fatalf("seed %d: SearchRequest.String = %q", seed, sr.String())
		}
		if len(sr.Domains()) != 1 || sr.Domains()[0] != dom {
			t.Fatalf("seed %d: Domains = %v", seed, sr.Domains())
		}

		fr, err := ParseFetchRequest(strings.NewReader(fmt.Sprintf(
			`{"model":"web-fetch","url":"https://%s/page/%d","objective":"read"}`, dom, seed,
		)))
		if err != nil {
			t.Fatalf("seed %d: ParseFetchRequest valid: %v", seed, err)
		}
		if !strings.Contains(fr.String(), "web.FetchRequest(") || fr.GoString() != fr.String() {
			t.Fatalf("seed %d: FetchRequest.String = %q", seed, fr.String())
		}

		checkResultsAndPage(t, fr, seed)
	}

	checkWebRejections(t)
}

func checkResultsAndPage(t *testing.T, fr *FetchRequest, seed uint64) {
	t.Helper()
	var rs Results
	title := "Title"
	pub := "2026-06-01T12:00:00Z"
	rs.Add("ftp://bad.example.com", &title, &pub, []string{"ignored"})
	rs.Add(fmt.Sprintf("https://example.com/%d", seed), &title, &pub, []string{"", "one", "two", "three", "four", "five", "six"})
	if rs.Len() != 1 || !strings.Contains(rs.String(), "web.Results(1") || rs.GoString() != rs.String() {
		t.Fatalf("seed %d: Results got len=%d str=%q", seed, rs.Len(), rs.String())
	}
	checkResultsCaps(t, &title, &pub)

	p := NewPage(fr, "ftp://invalid", &title, &pub, "hello").FetchedAt(&pub)
	if p.Truncated() || !strings.Contains(p.String(), "web.Page(") || p.GoString() != p.String() {
		t.Fatalf("seed %d: Page = %q", seed, p.String())
	}
	badDate := "not-a-date"
	if got := dateOf(&badDate); got != "" {
		t.Fatalf("seed %d: dateOf(bad) = %q, want empty", seed, got)
	}
}

func checkWebRejections(t *testing.T) {
	t.Helper()
	badSearch := []string{
		`{`,
		`{"queries":["q"]}`,
		fmt.Sprintf(`{"model":"m","queries":[%q]}`, strings.Repeat("q", MaxQueryChars+1)),
		`{"model":"m","queries":["q"],"objective":123}`,
		fmt.Sprintf(`{"model":"m","queries":["q"],"objective":%q}`, strings.Repeat("o", MaxObjectiveChars+1)),
		`{"model":"m","queries":["q"],"domains":"not-list"}`,
		`{"model":"m","queries":["q"],"domains":["1.2.3.4"]}`,
		`{"model":"m","queries":["q"],"domains":["-bad.com"]}`,
		`{"model":"m","queries":["q"],"domains":["bad!.com"]}`,
		`{"model":"m","queries":["q"],"domains":["localhost"]}`,
	}
	for _, raw := range badSearch {
		if _, err := ParseSearchRequest(strings.NewReader(raw)); err == nil {
			t.Fatalf("ParseSearchRequest(%s) succeeded, want error", raw)
		}
	}

	badFetch := []string{
		`{`,
		`{"url":"https://example.com"}`,
		`{"model":"m","url":123}`,
		`{"model":"m","url":"http://127.0.0.1/x"}`,
		`{"model":"m","url":"https://example.com:8443/x"}`,
		`{"model":"m","url":"https://example.com","objective":123}`,
		fmt.Sprintf(`{"model":"m","url":"https://example.com","objective":%q}`, strings.Repeat("o", MaxObjectiveChars+1)),
	}
	for _, raw := range badFetch {
		if _, err := ParseFetchRequest(strings.NewReader(raw)); err == nil {
			t.Fatalf("ParseFetchRequest(%s) succeeded, want error", raw)
		}
	}

	if PublicAddr(netip.Addr{}) {
		t.Fatal("invalid addr must not be PublicAddr")
	}
	if !PublicAddr(netip.MustParseAddr("::ffff:93.184.216.34")) {
		t.Fatal("mapped public IPv4 must be PublicAddr")
	}
	if PublicAddr(netip.MustParseAddr("100.64.0.1")) {
		t.Fatal("CGNAT 100.64.0.1 must not be PublicAddr")
	}
	if !numericLabel("0x7f000001") {
		t.Fatal("hex IPv4 numericLabel must be true")
	}
}

func checkResultsCaps(t *testing.T, title, pub *string) {
	t.Helper()
	var full Results
	long := strings.Repeat("x", MaxExcerptChars)
	for i := range MaxResults + 2 {
		full.Add(fmt.Sprintf("https://example.com/item/%d", i), title, pub, []string{long, "second"})
	}
	if full.Len() != MaxResults {
		t.Fatalf("Results capped at %d, want %d", full.Len(), MaxResults)
	}
}
