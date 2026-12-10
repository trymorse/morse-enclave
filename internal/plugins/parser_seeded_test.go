package plugins

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"strings"
	"testing"
)

func TestSeededPluginRequestParsersAndServerValidation(t *testing.T) {
	t.Log("intent: plugin Call, Token, and Revoke parsers and Server.Validate enforce every wire contract, header rule, and pinned-address check")
	rng := rand.New(rand.NewPCG(0x706c7567, 0x696e7365))

	assertSeededCallParser(t, rng)
	assertSeededTokenAndRevokeParsers(t, rng)
	assertServerValidationAndDial(t)
}

func assertSeededCallParser(t *testing.T, rng *rand.Rand) {
	t.Helper()
	valid := []map[string]any{
		{"server": "notes", "token": "tok-1", "session": "s-1", "write": nil, "message": map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{}}},
		{"server": "notes", "token": "tok-1", "session": "s-1", "write": nil, "message": map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}},
		{"server": "notes", "token": "tok-1", "session": "s-1", "write": nil, "message": map[string]any{"jsonrpc": "2.0", "id": 2, "method": "ping"}},
		{"server": "notes", "token": "tok-1", "session": nil, "write": nil, "message": map[string]any{"jsonrpc": "2.0", "id": 3, "method": "server/discover"}},
		{"server": "notes", "token": "tok-1", "session": "s-1", "write": nil, "message": map[string]any{"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": map[string]any{"cursor": "c1"}}},
		{"server": "notes", "token": "tok-1", "session": "s-1", "write": "write-id-0123456789abcdef", "headers": []map[string]any{{"name": "X-Tenant", "path": []string{"tenant"}}}, "message": map[string]any{"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": map[string]any{"name": "create_note", "arguments": map[string]any{"tenant": "acme", "title": "hi"}}}},
	}
	for i, body := range valid {
		raw, _ := json.Marshal(body)
		c, err := ParseCall(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("valid call %d: %v", i, err)
		}
		if c.GoString() != c.String() || strings.Contains(c.String(), "tok-1") {
			t.Errorf("call %d String: %q", i, c.String())
		}
	}

	_ = rng.IntN(10)
	badCalls := []string{
		`not-json`,
		`{"server":"","token":"t","message":{"jsonrpc":"2.0","id":1,"method":"ping"}}`,
		`{"server":"notes","token":"","message":{"jsonrpc":"2.0","id":1,"method":"ping"}}`,
		`{"server":"notes","token":"t","write":"short","message":{"jsonrpc":"2.0","id":1,"method":"ping"}}`,
		`{"server":"notes","token":"t","session":"bad\nline","message":{"jsonrpc":"2.0","id":1,"method":"ping"}}`,
		`{"server":"notes","token":"t","headers":[{"name":"X-A","path":["a"]}],"message":{"jsonrpc":"2.0","id":1,"method":"ping"}}`,
		`{"server":"notes","token":"t","headers":[{"name":"Bad Name","path":["a"]}],"message":{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"n","arguments":{"a":"1"}}}}`,
		`{"server":"notes","token":"t","message":{"jsonrpc":"1.0","id":1,"method":"ping"}}`,
		`{"server":"notes","token":"t","message":{"jsonrpc":"2.0","id":1,"method":"unknown/method"}}`,
		`{"server":"notes","token":"t","message":{"jsonrpc":"2.0","method":"ping"}}`,
		`{"server":"notes","token":"t","message":{"jsonrpc":"2.0","id":1,"method":"notifications/initialized"}}`,
		`{"server":"notes","token":"t","message":{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","extra":"` + strings.Repeat("x", MaxCallBody+10) + `"}}}`,
	}
	for i, raw := range badCalls {
		if _, err := ParseCall(strings.NewReader(raw)); err == nil {
			t.Errorf("bad call %d accepted: %s", i, raw)
		}
	}

	assertCallPreparedRules(t)
}

func assertCallPreparedRules(t *testing.T) {
	t.Helper()
	parse := func(raw string) *Call {
		t.Helper()
		c, err := ParseCall(strings.NewReader(raw))
		if err != nil {
			t.Fatalf("ParseCall(%s): %v", raw, err)
		}
		return c
	}
	if _, _, err := parse(`{"server":"n","token":"t","message":{"jsonrpc":"2.0","id":1,"method":"server/discover"}}`).encode(November2025); err == nil {
		t.Error("server/discover accepted on November2025")
	}
	if _, _, err := parse(`{"server":"n","token":"t","session":"s-1","message":{"jsonrpc":"2.0","id":1,"method":"server/discover"}}`).encode(July2026); err == nil {
		t.Error("session accepted on July2026")
	}
	if _, _, err := parse(`{"server":"n","token":"t","headers":[{"name":"X-A","path":["a"]}],"message":{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"n","arguments":{"a":"1"}}}}`).encode(November2025); err == nil {
		t.Error("headers accepted on November2025")
	}
	if _, _, err := parse(`{"server":"n","token":"t","message":{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}}`).encode(November2025); err == nil {
		t.Error("wrong protocolVersion accepted")
	}
	if _, _, err := parse(`{"server":"n","token":"t","message":{"jsonrpc":"2.0","id":1,"method":"initialize","params":"bad"}}`).encode(November2025); err == nil {
		t.Error("non-object initialize params accepted")
	}
	if _, _, err := parse(`{"server":"n","token":"t","headers":[{"name":"X-B","path":["b"]},{"name":"X-I","path":["i"]},{"name":"X-U","path":["u"]},{"name":"X-M","path":["missing"]}],"message":{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"n","arguments":{"b":true,"i":42,"u":"héllo"}}}}`).encode(July2026); err != nil {
		t.Fatalf("valid July2026 headers failed: %v", err)
	}
	if _, _, err := parse(`{"server":"n","token":"t","headers":[{"name":"X-Big","path":["n"]}],"message":{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"n","arguments":{"n":9007199254740993}}}}`).encode(July2026); err == nil {
		t.Error("unsafe integer header accepted")
	}
	if _, _, err := parse(`{"server":"n","token":"t","headers":[{"name":"X-Arr","path":["a"]}],"message":{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"n","arguments":{"a":[1,2]}}}}`).encode(July2026); err == nil {
		t.Error("array header value accepted")
	}
	if _, hdrs, err := parse(`{"server":"n","token":"t","headers":[{"name":"X-Obj","path":["a","b"]}],"message":{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"n","arguments":{"a":"not-obj"}}}}`).encode(July2026); err != nil || hdrs.Get("X-Obj") != "" {
		t.Errorf("path through non-object: hdrs=%v err=%v", hdrs, err)
	}
}

func assertSeededTokenAndRevokeParsers(t *testing.T, _ *rand.Rand) {
	t.Helper()
	authCode := `{"server":"notes","request":"req-0123456789abcdef","grant":"authorization_code","code":"c1","verifier":"` + strings.Repeat("a", 43) + `"}`
	tok, err := ParseToken(strings.NewReader(authCode))
	if err != nil || tok.GoString() != tok.String() || strings.Contains(tok.String(), "c1") {
		t.Fatalf("ParseToken auth_code: %v %q", err, tok.String())
	}
	refresh := `{"server":"notes","request":"req-0123456789abcdef","grant":"refresh_token","refresh_token":"r1"}`
	if _, err := ParseToken(strings.NewReader(refresh)); err != nil {
		t.Fatalf("ParseToken refresh: %v", err)
	}
	for _, bad := range []string{
		`{}`,
		`{"server":"notes","request":"short","grant":"refresh_token","refresh":"r1"}`,
		`{"server":"notes","request":"req-0123456789abcdef","grant":"other"}`,
		`{"server":"notes","request":"req-0123456789abcdef","grant":"authorization_code","code":"c1","verifier":"short"}`,
		`{"server":"notes","request":"req-0123456789abcdef","grant":"refresh_token"}`,
	} {
		if _, err := ParseToken(strings.NewReader(bad)); err == nil {
			t.Errorf("ParseToken(%s) succeeded", bad)
		}
	}

	rv, err := ParseRevoke(strings.NewReader(`{"server":"notes","token":"tok-1","hint":"access_token"}`))
	if err != nil || rv.GoString() != rv.String() || strings.Contains(rv.String(), "tok-1") {
		t.Fatalf("ParseRevoke valid: %v", err)
	}
	for _, bad := range []string{
		`{}`,
		`{"server":"notes","token":""}`,
		`{"server":"notes","token":"t","hint":"invalid_hint"}`,
	} {
		if _, err := ParseRevoke(strings.NewReader(bad)); err == nil {
			t.Errorf("ParseRevoke(%s) succeeded", bad)
		}
	}
}

func assertServerValidationAndDial(t *testing.T) {
	t.Helper()
	base := Server{
		ID: "notes", MCP: "https://mcp.example/v1", Resource: "https://mcp.example",
		Protocol: November2025, Token: "https://auth.example/token", Revoke: "https://auth.example/revoke",
		Clients: ClientDocuments("notes"), RPM: 60,
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("base.Validate: %v", err)
	}
	if base.TokenResource() != "https://mcp.example" || !strings.HasSuffix(base.Callback("dev"), "/plugins/callback/notes") {
		t.Errorf("TokenResource/Callback mismatch")
	}
	noRes := base
	noRes.Resource = ""
	if noRes.TokenResource() != base.MCP {
		t.Errorf("TokenResource default = %q", noRes.TokenResource())
	}
	conf := base
	conf.Auth = SecretPost
	conf.SecretEnv = "NOTES_SECRET"
	if got := SecretEnvs([]Server{base, conf, conf}); len(got) != 1 || got[0] != "NOTES_SECRET" {
		t.Errorf("SecretEnvs = %v", got)
	}

	muts := []func(*Server){
		func(s *Server) { s.ID = "BAD!" },
		func(s *Server) { s.MCP = "http://mcp.example/v1" },
		func(s *Server) { s.Token = "https://auth.example/token?a=1" },
		func(s *Server) { s.Protocol = "2020-01-01" },
		func(s *Server) { s.Clients = map[string]string{"dev": "d"} },
		func(s *Server) { s.Auth = SecretBasic },
		func(s *Server) { s.RPM = 0 },
	}
	for i, m := range muts {
		s := base
		m(&s)
		if err := s.Validate(); err == nil {
			t.Errorf("invalid server %d validated", i)
		}
	}

	if NewClient() == nil {
		t.Error("NewClient returned nil")
	}
	if err := publicOnly("tcp4", "127.0.0.1:443", nil); err == nil {
		t.Error("publicOnly allowed loopback")
	}
	if err := publicOnly("tcp4", "not-an-addr", nil); err == nil {
		t.Error("publicOnly allowed bad addr")
	}
	if err := publicOnly("tcp4", "1.1.1.1:443", nil); err != nil {
		t.Errorf("publicOnly refused 1.1.1.1: %v", err)
	}
}
