package main

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/workflow"
)

// A server set to CVSS 4.0 on Admin › Structure: a finding is scored in the
// calculator, over MCP and by a push, and the page, the list and the report
// have the score FIRST prints for the vector (TestScore40Known in
// internal/cvss has the pages). A new 3.1 vector is refused on each way.
func TestCVSS40EndToEnd(t *testing.T) {
	const pw = "correct horse battery"
	lg, _ := logs.NewRecorder()
	s := serveLogged(t, lg, hookBinary(t), pw)
	for _, title := range []string{"SQL injection", "Weak cipher"} {
		if _, err := s.st.CreateFinding("acme", title, gitrepo.Author{Name: "alice", Email: "alice@yars.local"}); err != nil {
			t.Fatal(err)
		}
	}

	login := func(user string) *http.Client {
		t.Helper()
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		c := &http.Client{Jar: jar}
		resp, err := c.PostForm(s.url+"/login", url.Values{"username": {user}, "password": {pw}})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("login of %s: %d", user, resp.StatusCode)
		}
		return c
	}
	read := func(resp *http.Response, err error) (int, string) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(b)
	}
	alice, dora := login("alice"), login("dora")

	// the version, on Structure
	_, page := read(dora.Get(s.url + "/admin/structure"))
	base := regexp.MustCompile(`name="base" value="([^"]+)"`).FindStringSubmatch(page)
	if base == nil || !strings.Contains(page, `<option value="4.0">4.0</option>`) {
		t.Fatal("Structure does not offer 4.0")
	}
	cfg := config.Default()
	form := url.Values{"op": {"save"}, "base": {base[1]}, "drawn": {"3.1"}, "version": {"4.0"},
		"section": cfg.Sections, "detail": cfg.DetailsRows, "severity": cfg.Severities, "report": cfg.ReportSections}
	if code, b := read(dora.PostForm(s.url+"/admin/structure", form)); code != 200 {
		t.Fatalf("Save on Structure: %d\n%s", code, b)
	}
	if raw, err := os.ReadFile(config.ConfigPath(s.dir)); err != nil || !strings.Contains(string(raw), `version: "4.0"`) {
		t.Fatalf("config.yaml: %v\n%s", err, raw)
	}

	// shows reports whether the pages of F-001 have the vector and its score
	shows := func(what, vector, score, severity string) {
		t.Helper()
		ref, err := s.st.Finding("acme", "1")
		if err != nil {
			t.Fatal(err)
		}
		if m := ref.F.Meta; m.CVSS != vector || m.Severity != severity {
			t.Fatalf("%s: the file has %s, %s", what, m.CVSS, m.Severity)
		}
		for path, want := range map[string]string{
			"/e/acme/f/1": `<span class="tag score">` + score + `</span>`,
			"/e/acme":     score,
		} {
			if code, b := read(alice.Get(s.url + path)); code != 200 || !strings.Contains(b, want) {
				t.Errorf("%s, %s: %d, no %s", what, path, code, want)
			}
		}
	}

	// the calculator
	pick := func(vector string) url.Values {
		out := url.Values{}
		for i, part := range strings.Split(vector, "/") {
			k, v, _ := strings.Cut(part, ":")
			if i == 0 {
				k = "version"
			}
			out.Set(k, v)
		}
		return out
	}
	const vec83 = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N"
	if code, b := read(alice.PostForm(s.url+"/e/acme/f/1/cvss", pick(vec83))); code != 200 {
		t.Fatalf("Save in the calculator: %d\n%s", code, b)
	}
	shows("the calculator", vec83, "8.3", "high")
	const vec31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	if code, b := read(alice.PostForm(s.url+"/e/acme/f/2/cvss", pick(vec31))); code != http.StatusConflict {
		t.Errorf("a 3.1 vector in the calculator: %d\n%s", code, b)
	}

	// MCP
	tok, _, err := auth.NewTokens(s.d).Create("alice", "alice", db.TokenSpec{Kind: db.TokenMCP, Scopes: []string{db.ScopeAll}})
	if err != nil {
		t.Fatal(err)
	}
	call := func(tool, args string) string {
		t.Helper()
		req, _ := http.NewRequest("POST", s.url+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+tool+`","arguments":`+args+`}}`))
		req.Header.Set("Authorization", "Bearer "+tok)
		_, b := read(http.DefaultClient.Do(req))
		return b
	}
	const vec77 = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	if b := call("set_field", `{"engagement":"acme","finding":"F-001","field":"cvss","value":"`+vec77+`"}`); strings.Contains(b, `"isError":true`) {
		t.Fatalf("set_field: %s", b)
	}
	shows("MCP", vec77, "7.7", "high")
	if b := call("list_findings", `{"engagement":"acme"}`); !strings.Contains(b, `7.7`) {
		t.Errorf("list_findings: %s", b)
	}
	if b := call("set_field", `{"engagement":"acme","finding":"F-002","field":"cvss","value":"`+vec31+`"}`); !strings.Contains(b, "this server scores in CVSS 4.0") {
		t.Errorf("a 3.1 vector over MCP: %s", b)
	}

	// a push
	clone := filepath.Join(t.TempDir(), "acme")
	remote := strings.Replace(s.url, "http://", "http://alice:"+url.QueryEscape(tokenFor(t, s, "alice"))+"@", 1) + "/git/e/acme"
	if b, err := exec.Command("git", "clone", "-q", remote, clone).CombinedOutput(); err != nil {
		t.Fatalf("clone: %v %s", err, b)
	}
	push := func(finding, old, new string) (string, error) {
		t.Helper()
		ref, err := s.st.Finding("acme", finding)
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(clone, "findings", ref.Dir, "finding.md")
		b, err := os.ReadFile(file)
		if err != nil || !strings.Contains(string(b), old) {
			t.Fatalf("finding.md lacks %q: %v\n%s", old, err, b)
		}
		if err := os.WriteFile(file, []byte(strings.Replace(string(b), old, new, 1)), 0o644); err != nil {
			t.Fatal(err)
		}
		git := func(args ...string) (string, error) {
			cmd := exec.Command("git", append([]string{"-C", clone, "-c", "user.name=alice", "-c", "user.email=alice@yars.local", "-c", "commit.gpgsign=false"}, args...)...)
			cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
			out, err := cmd.CombinedOutput()
			return string(out), err
		}
		if out, err := git("commit", "-qam", "cvss"); err != nil {
			t.Fatalf("commit: %v %s", err, out)
		}
		return git("push", "origin", "HEAD:main")
	}
	const vec93 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	if out, err := push("1", "severity: high\ncvss: "+vec77+"\n", "severity: critical\ncvss: "+vec93+"\n"); err != nil {
		t.Fatalf("push: %v\n%s", err, out)
	}
	shows("a push", vec93, "9.3", "critical")
	if out, err := push("2", "\ncvss: \"\"\n", "\ncvss: "+vec31+"\n"); err == nil || !strings.Contains(out, "this server scores in CVSS 4.0") {
		t.Errorf("a push of a 3.1 vector: %v\n%s", err, out)
	}

	// the report, which has complete findings only
	ref, err := s.st.Finding("acme", "1")
	if err != nil {
		t.Fatal(err)
	}
	uAlice, uCarol := config.User{Username: "alice", Role: "pentester"}, config.User{Username: "carol", Role: "reviewer"}
	if err := s.st.SetReviewers("acme", ref.Dir, []string{"carol"}, uAlice); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		a workflow.Action
		u config.User
	}{{workflow.Submit, uAlice}, {workflow.Clear, uCarol}, {workflow.Approve, config.User{Username: "dora", Role: "director"}}} {
		if err := s.st.Transition("acme", ref.Dir, step.a, "", step.u); err != nil {
			t.Fatal(err)
		}
	}
	if code, b := read(alice.Get(s.url + "/e/acme/export/preview?finding=" + ref.Dir)); code != 200 || !strings.Contains(b, vec93) || !strings.Contains(b, "9.3") {
		t.Errorf("the report: %d, no score 9.3 of the vector", code)
	}
}

// tokenFor is a git token of user.
func tokenFor(t *testing.T, s *served, user string) string {
	t.Helper()
	tok, _, err := auth.NewTokens(s.d).Create(user, user, db.TokenSpec{Kind: db.TokenGit, Scopes: []string{db.ScopeAll}})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}
