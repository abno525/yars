package main

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/logs"
)

// The MCP endpoint of yars serve has the website's exports: it lists where one
// can go, and what the website refuses is refused in the same words.
func TestServeMCPExports(t *testing.T) {
	lg, _ := logs.NewRecorder()
	s := serveLogged(t, lg, "zqmcpexport7f3kq")
	if _, err := s.st.CreateFinding("acme", "SQL injection", gitrepo.Author{Name: "alice", Email: "alice@yars.local"}); err != nil {
		t.Fatal(err)
	}
	tok, _, err := auth.NewTokens(s.d).Create("alice", "alice", db.TokenSpec{Kind: db.TokenMCP, Scopes: []string{db.ScopeAll}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ tool, args, says string }{
		{"list_destinations", `{"engagement":"acme"}`, `\"id\":\"download:zip\",\"kind\":\"download\"`},
		{"export", `{"engagement":"acme","destination":"download:zip","findings":"F-001"}`, `\"code\":\"invalid\",\"message\":\"F-001 is draft\"`},
		{"get_export", `{"engagement":"acme"}`, `\"state\":\"none\"`},
	} {
		req, err := http.NewRequest("POST", s.url+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+c.tool+`","arguments":`+c.args+`}}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(b), c.says) {
			t.Errorf("%s: %d %s, want %s", c.tool, resp.StatusCode, b, c.says)
		}
	}
	// the address of an export's file is served, to a token alone
	for bearer, want := range map[string]int{tok: http.StatusNotFound, "yars_nope": http.StatusUnauthorized} {
		req, err := http.NewRequest("GET", s.url+"/mcp/export/acme/none", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+bearer)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("an export's file: %d, want %d", resp.StatusCode, want)
		}
	}
}
