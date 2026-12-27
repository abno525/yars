package mcp

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// fakeExports is an Exports that keeps what it was started with; err refuses
// every start.
type fakeExports struct {
	started []string
	role    string // the role the last start's account came with (EngRole)
	err     error
	job     *ExportJob
}

func (x *fakeExports) Destinations(u config.User, eng string) ([]Destination, error) {
	return []Destination{
		{ID: "download:pdf", Name: "PDF report", Kind: KindDownload, Off: true},
		{ID: "jira", Name: planted, Kind: KindSend, Statuses: []string{"complete"}, Marks: true},
	}, nil
}

func (x *fakeExports) Start(u config.User, eng, dest string, dirs []string) (string, error) {
	if x.err != nil {
		return "", x.err
	}
	x.role = u.EngRole
	x.started = append(x.started, fmt.Sprint(u.Username, "#", u.Token, " ", eng, " ", dest, " ", strings.Join(dirs, ",")))
	return fmt.Sprint("job-", len(x.started)), nil
}

func (x *fakeExports) Job(u config.User, eng, job string) (ExportJob, bool) {
	if x.job == nil || (job != "" && job != x.job.ID) {
		return ExportJob{}, false
	}
	return *x.job, true
}

func (x *fakeExports) SendFile(w http.ResponseWriter, u config.User, eng, job string) bool {
	if x.job == nil || job != x.job.ID || x.job.File == "" {
		return false
	}
	fmt.Fprint(w, u.Username, " ", eng, " ", x.job.File)
	return true
}

// exportFx is stateFx in the state complete with exports.
func exportFx(t *testing.T) (*fx, *fakeExports) {
	t.Helper()
	f, x := stateFx(t, "complete"), &fakeExports{}
	f.s.Exports = x
	return f, x
}

// toJira is export's arguments for findings to the destination jira.
func toJira(findings string) map[string]any {
	return map[string]any{"engagement": "acme", "destination": "jira", "findings": findings}
}

// The three tools: where an export can go, its start with each finding by any
// of its names, and the job in each state. Other people's words (a
// destination's name, why a job failed or a finding was not sent, a page's
// address with its title) are under untrusted.
func TestExportTools(t *testing.T) {
	f, x := exportFx(t)
	second, err := f.s.Store.CreateFinding("acme", "Missing HSTS", alice.GitAuthor())
	if err != nil {
		t.Fatal(err)
	}
	acme := map[string]any{"engagement": "acme"}
	wire := func(tool string, a map[string]any, want string) {
		t.Helper()
		if text, isErr := f.wire(alice, tool, a); isErr || text != want {
			t.Errorf("%s: %s\nwant %s", tool, text, want)
		}
	}
	wire("list_destinations", acme, `{"ok":true,"items":[`+
		`{"id":"download:pdf","kind":"download","statuses":["complete","reported"],"marks_reported":false,"off":true,"untrusted":{"name":"PDF report"}},`+
		`{"id":"jira","kind":"send","statuses":["complete"],"marks_reported":true,"untrusted":{"name":"`+planted+`"}}],"next":""}`)
	wire("export", toJira(" 1, F-002-missing-hsts,,"), `{"ok":true,"job":"job-1","state":"queued"}`)
	if want := "alice#0 acme jira F-001-sql-injection," + second.Dir; len(x.started) != 1 || x.started[0] != want {
		t.Errorf("started %q, want %q", x.started, want)
	}

	wire("get_export", acme, `{"ok":true,"state":"none"}`)
	x.job = &ExportJob{ID: "job-1", State: "queued"}
	wire("get_export", acme, `{"ok":true,"job":"job-1","state":"queued","page":"/e/acme/export"}`)
	wire("get_export", map[string]any{"engagement": "acme", "job": "job-9"}, `{"ok":true,"state":"none"}`)
	x.job = &ExportJob{ID: "job-1", State: "ready", File: "acme.pdf", Size: 1234}
	wire("get_export", map[string]any{"engagement": "acme", "job": "job-1"}, `{"ok":true,"job":"job-1","state":"ready","page":"/e/acme/export","file":"acme.pdf","size":1234,"download":"/mcp/export/acme/job-1"}`)
	x.job = &ExportJob{ID: "job-1", State: "failed", Reason: planted}
	wire("get_export", acme, `{"ok":true,"job":"job-1","state":"failed","page":"/e/acme/export","untrusted":{"reason":"`+planted+`"}}`)
	x.job = &ExportJob{ID: "job-1", State: "ready", Sent: []SentFinding{{ID: "F-001", OK: true, Marked: true, URL: "https://wiki.example/pages/99/" + planted}, {ID: "F-002", Error: planted},
		{ID: "F-003", OK: true, Error: "not marked reported", Note: "PEN-7 was not found, a new issue was made"}}, // it changed while it was sent
		Unreadable: []string{"F-004", "F-005"}}
	wire("get_export", acme, `{"ok":true,"job":"job-1","state":"ready","page":"/e/acme/export","sent":[`+
		`{"id":"F-001","ok":true,"marked":true,"untrusted":{"url":"https://wiki.example/pages/99/`+planted+`"}},{"id":"F-002","ok":false,"marked":false,"untrusted":{"error":"`+planted+`"}},`+
		`{"id":"F-003","ok":true,"marked":false,"untrusted":{"error":"not marked reported","note":"PEN-7 was not found, a new issue was made"}}],"unreadable":["F-004","F-005"]}`)

	cfg := f.s.conf()
	cfg.BaseURL = "https://yars.example.com"
	f.s.Store.SetConfig(cfg)
	x.job = &ExportJob{ID: "job-1", State: "running"}
	wire("get_export", acme, `{"ok":true,"job":"job-1","state":"running","page":"https://yars.example.com/e/acme/export"}`)
	x.job = &ExportJob{ID: "job-1", State: "ready", File: "acme.pdf", Size: 1234}
	wire("get_export", acme, `{"ok":true,"job":"job-1","state":"ready","page":"https://yars.example.com/e/acme/export","file":"acme.pdf","size":1234,"download":"https://yars.example.com/mcp/export/acme/job-1"}`)
	// a token that may not fetch the file gets no address of it
	if text, isErr := f.callTok(alice, mcpToken("read"), "get_export", acme); isErr || strings.Contains(text, "download") || !strings.Contains(text, `"file":"acme.pdf"`) {
		t.Errorf("get_export with a read-only token: %s", text)
	}
}

// The file of an export is for a token of its account that may export and is
// valid for the engagement. Everybody else gets no byte of it.
func TestExportFile(t *testing.T) {
	f, x := exportFx(t)
	d := f.s.Store.DB()
	if err := d.AddUser(config.User{Username: "zed", Role: "pentester"}); err != nil {
		t.Fatal(err)
	}
	tk := auth.NewTokens(d)
	mux := http.NewServeMux()
	mux.Handle(ExportFileRoute, f.s.FileHandler(tk))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	token := func(user string, spec db.TokenSpec) string {
		t.Helper()
		if spec.Kind == "" {
			spec.Kind = db.TokenMCP
		}
		if spec.Scopes == nil {
			spec.Scopes = []string{"export"}
		}
		tok, _, err := tk.Create("cli", user, spec)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	get := func(tok, path string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, strings.TrimSpace(string(b))
	}
	const file = "/mcp/export/acme/job-1"
	x.job = &ExportJob{ID: "job-1", State: "ready", File: "acme.pdf", Size: 1234}
	good := token("alice", db.TokenSpec{})
	for _, c := range []struct {
		what, tok, path string
		code            int
		says            string
	}{
		{"the account's token", good, file, 200, "alice acme acme.pdf"},
		{"another token of the account", token("alice", db.TokenSpec{Engagements: []string{"acme"}}), file, 200, "alice acme acme.pdf"},
		{"no token", "", file, 401, "a valid YARS MCP token is required"},
		{"an unknown token", "yars_nope", file, 401, "a valid YARS MCP token is required"},
		{"a git token", token("alice", db.TokenSpec{Kind: db.TokenGit, Scopes: []string{db.ScopeRead}}), file, 401, "a valid YARS MCP token is required"},
		{"a token that may not export", token("alice", db.TokenSpec{Scopes: []string{"edit"}}), file, 403, "not allowed: this token may not export"},
		{"a token for another engagement", token("alice", db.TokenSpec{Engagements: []string{"beta"}}), file, 403, "not allowed: this token is not valid for engagement acme"},
		{"off the team", token("zed", db.TokenSpec{}), file, 404, "not found"},
		{"another job", good, "/mcp/export/acme/job-2", 404, "not found"},
		{"no such engagement", good, "/mcp/export/nope/job-1", 404, "not found"},
	} {
		if code, body := get(c.tok, c.path); code != c.code || body != c.says {
			t.Errorf("%s: %d %q, want %d %q", c.what, code, body, c.code, c.says)
		}
	}
	x.job.File = ""
	if code, body := get(good, file); code != 404 || body != "not found" {
		t.Errorf("a job without a file: %d %q", code, body)
	}
	if err := d.SetDisabled("alice", true); err != nil {
		t.Fatal(err)
	}
	if code, _ := get(good, file); code != 401 {
		t.Errorf("a disabled account: %d", code)
	}
}

// What export refuses itself, and the refusals of the exports with their codes.
func TestExportRefusals(t *testing.T) {
	f, x := exportFx(t)
	for _, c := range []struct {
		what       string
		args       map[string]any
		err        error
		code, says string
	}{
		{"an unknown finding", toJira("F-001,F-099"), nil, "not_found", `unknown finding "F-099"`},
		{"blank findings", toJira(" "), nil, "invalid", `missing argument "findings"`},
		{"no findings", map[string]any{"engagement": "acme", "destination": "jira"}, nil, "invalid", `missing argument "findings"`},
		{"a blank destination", map[string]any{"engagement": "acme", "destination": " ", "findings": "F-001"}, nil, "invalid", `missing argument "destination"`},
		{"another export runs", toJira("F-001"), Refuse("busy", "an export of yours is still being made"), "busy", "an export of yours is still being made"},
		{"somebody else's finding", toJira("F-001"), Refuse("not_allowed", "only the author"), "not_allowed", "only the author"},
		{"an archived engagement", toJira("F-001"), store.ErrArchived, "archived", "the engagement is archived"},
	} {
		x.err = c.err
		text, isErr := f.call(alice, "export", c.args)
		refused(t, c.what, text, isErr, c.code, c.says)
	}
	x.err = nil
	text, isErr := f.call(config.User{Username: "zed", Role: "pentester"}, "export", toJira("F-001"))
	refused(t, "off the team", text, isErr, "not_found", "not found")
	if len(x.started) != 0 {
		t.Errorf("a refused call started %q", x.started)
	}
}

// An export needs the token action export; its row in the audit log names the
// token, and a retry with the same key starts nothing.
func TestExportToken(t *testing.T) {
	f, one, _ := keyFx(t)
	x := &fakeExports{job: &ExportJob{ID: "job-1", State: "queued"}}
	f.s.Exports = x
	text, isErr := f.callTok(alice, mcpToken("read", "status", "edit"), "export", toJira("F-001"))
	refused(t, "without the action", text, isErr, "not_allowed", "this token may not export")
	for _, tool := range []string{"list_destinations", "get_export"} {
		if text, isErr := f.callTok(alice, mcpToken("read"), tool, map[string]any{"engagement": "acme"}); isErr {
			t.Errorf("%s with a read-only token: %s", tool, text)
		}
	}
	one.Scopes = []string{"export"}
	before := len(f.auditRows())
	a := toJira("F-001")
	a["idempotency_key"] = "k-1"
	first, isErr := f.callTok(alice, one, "export", a)
	if isErr {
		t.Fatal(first)
	}
	again, _ := f.callTok(alice, one, "export", a)
	if want := fmt.Sprintf("alice#%d acme jira F-001-sql-injection", one.ID); again != first || len(x.started) != 1 || x.started[0] != want {
		t.Errorf("the retry: %s, started %q, want %q once", again, x.started, want)
	}
	if rows, want := f.auditRows(), fmt.Sprintf("alice mcp.export acme token #%d", one.ID); len(rows) != before+1 || !slices.Contains(rows, want) {
		t.Errorf("audit rows %q, want one more: %q", rows, want)
	}
}
