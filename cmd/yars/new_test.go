package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitserve"
	"github.com/abno525/yars/internal/store"
)

// newEnv is a push environment whose git server reserves numbers, with bob on
// acme's team beside alice. The server has F-001.
func newEnv(t *testing.T) *pushEnv {
	t.Helper()
	var gs *gitserve.Server
	p := newPushEnvWith(t, func(s *gitserve.Server) { gs = s })
	gs.Reserve = p.st.ReserveIDs
	gs.Sections = func() []string { return p.st.Config().Sections }
	d := p.st.DB()
	if err := d.AddUser(config.User{Username: "bob", Role: "pentester", PasswordHash: testHash(t, "pw")}); err != nil {
		t.Fatal(err)
	}
	if err := d.AddMembers("acme", "bob"); err != nil {
		t.Fatal(err)
	}
	return p
}

// acme is the engagement in the recursive clone of alice.
func (p *pushEnv) acme() string { return filepath.Join(p.clone, "engagements", "acme") }

// engClone is user's clone of acme alone.
func (p *pushEnv) engClone(user string) string {
	p.t.Helper()
	dst := filepath.Join(p.t.TempDir(), "acme")
	cmd := exec.Command("git", "clone", "-q", withLogin(p.t, p.url, user, "pw")+"/git/e/acme", dst)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		p.t.Fatalf("clone: %v %s", err, out)
	}
	return dst
}

func (p *pushEnv) reserved() map[int]string {
	p.t.Helper()
	got, err := p.st.DB().Reserved("acme")
	if err != nil {
		p.t.Fatal(err)
	}
	return got
}

// gitAs runs git in dir as user and returns what it says.
func gitAs(t *testing.T, dir, user string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=" + user, "-c", "user.email=" + user + "@yars.local", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// newFile runs yars new in dir and returns the file it made.
func newFile(t *testing.T, dir string, args ...string) (string, *finding.Finding) {
	t.Helper()
	code, out, errOut := yars(t, "", append([]string{"new", "--data", dir}, args...)...)
	if code != 0 || errOut != "" || strings.Count(out, "\n") != 1 {
		t.Fatalf("yars new %v: exit %d\n%s%s", args, code, out, errOut)
	}
	path := strings.TrimSpace(out)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	f, err := finding.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return path, f
}

// newFails runs yars new in dir: it must exit with code, say want on stderr,
// print nothing on stdout and leave the clone as it was.
func newFails(t *testing.T, dir string, code int, want string, args ...string) {
	t.Helper()
	before, _ := os.ReadDir(filepath.Join(dir, "findings"))
	got, out, errOut := yars(t, "", append([]string{"new", "--data", dir}, args...)...)
	if got != code || out != "" || !strings.Contains(errOut, want) || !strings.HasPrefix(errOut, "yars: ") || strings.Count(errOut, "\n") != 1 {
		t.Errorf("yars new %q: exit %d, want %d and %q\nstdout %q\nstderr %q", args, got, code, want, out, errOut)
	}
	if after, _ := os.ReadDir(filepath.Join(dir, "findings")); len(after) != len(before) {
		t.Errorf("yars new %q made a finding: %v", args, after)
	}
}

func sectionNames(f *finding.Finding) string {
	var out []string
	for _, s := range f.Sections {
		out = append(out, s.Name)
	}
	return strings.Join(out, ", ")
}

// A new finding's file: the server's number, sections and account name, in a
// folder git does not know yet. Its push is accepted and ends the
// reservation.
func TestNewMakesFinding(t *testing.T) {
	p := newEnv(t)
	cfg := config.Default()
	cfg.Sections = []string{"Summary", "Proof"} // since alice cloned
	p.st.SetConfig(cfg)
	path, f := newFile(t, p.acme(), " SQL injection in the export ")
	if want := filepath.Join("engagements", "acme", "findings", "F-002-sql-injection-in-the-export", "finding.md"); !filepath.IsAbs(path) || !strings.HasSuffix(path, want) {
		t.Errorf("path %s", path)
	}
	if m := f.Meta; m.ID != "F-002" || m.Title != "SQL injection in the export" || m.Author != "alice" || sectionNames(f) != "Summary, Proof" {
		t.Errorf("finding %+v, sections %s", m, sectionNames(f))
	}
	if got := p.reserved(); len(got) != 1 || got[2] != "alice" {
		t.Errorf("reserved %v", got)
	}
	if st := gitAs(t, p.acme(), "alice", "status", "--porcelain"); st != "?? findings/F-002-sql-injection-in-the-export/\n" {
		t.Errorf("git status:\n%s", st)
	}
	gitAs(t, p.acme(), "alice", "add", "findings")
	gitAs(t, p.acme(), "alice", "commit", "-qm", "F-002: create")
	gitAs(t, p.acme(), "alice", "push", "-q", "origin", "HEAD")
	if _, err := p.st.Finding("acme", "F-002"); err != nil {
		t.Error(err)
	}
	if got := p.reserved(); len(got) != 0 {
		t.Errorf("reserved after the push: %v", got)
	}
}

// A server runs with a config.yaml edited by hand whose section names
// Admin › Structure would refuse: a finding is made with them all the same.
func TestNewServersSections(t *testing.T) {
	p := newEnv(t)
	for i, raw := range []string{"sections: [Impact, impact]", "sections: ['Impact ', '# Proof']", "sections: [" + strings.Repeat("a", 81) + "]"} {
		cfg, err := config.Parse([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		p.st.SetConfig(cfg)
		_, f := newFile(t, p.acme(), "XSS")
		var want []string
		for _, s := range cfg.Sections {
			want = append(want, strings.TrimSpace(s))
		}
		if f.Meta.ID != "F-00"+strconv.Itoa(i+2) || sectionNames(f) != strings.Join(want, ", ") {
			t.Errorf("%s: %s, sections %q", raw, f.Meta.ID, sectionNames(f))
		}
	}
	gitAs(t, p.acme(), "alice", "add", "findings")
	gitAs(t, p.acme(), "alice", "commit", "-qm", "three findings")
	gitAs(t, p.acme(), "alice", "push", "-q", "origin", "HEAD")
}

// Two people start from the same commit, and someone makes a finding on the
// website in between: three numbers, and both pushes are accepted.
func TestNewTwoPeople(t *testing.T) {
	p := newEnv(t)
	alice, bob := p.engClone("alice"), p.engClone("bob")
	_, a := newFile(t, alice, "XSS")
	web, err := p.st.CreateFinding("acme", "Open redirect", config.User{Username: "dora"}.GitAuthor())
	if err != nil {
		t.Fatal(err)
	}
	_, b := newFile(t, bob, "XSS")
	if a.Meta.ID != "F-002" || web.F.Meta.ID != "F-003" || b.Meta.ID != "F-004" || b.Meta.Author != "bob" {
		t.Fatalf("alice %s, website %s, bob %s by %s", a.Meta.ID, web.F.Meta.ID, b.Meta.ID, b.Meta.Author)
	}
	for user, dir := range map[string]string{"alice": alice, "bob": bob} {
		gitAs(t, dir, user, "add", "findings")
		gitAs(t, dir, user, "commit", "-qm", "a finding")
		gitAs(t, dir, user, "pull", "-q", "--no-rebase", "--no-edit")
		gitAs(t, dir, user, "push", "-q")
	}
	if refs, err := p.st.ListFindings("acme"); err != nil || len(refs) != 4 {
		t.Fatalf("%d findings, %v", len(refs), err)
	}
}

func TestNewCount(t *testing.T) {
	p := newEnv(t)
	code, out, errOut := yars(t, "", "new", "--data", p.acme(), "--count", "3")
	if code != 0 || out != "F-002\nF-003\nF-004\n" || errOut != "" {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	if got := p.reserved(); len(got) != 3 {
		t.Errorf("reserved %v", got)
	}
	if ents, _ := os.ReadDir(filepath.Join(p.acme(), "findings")); len(ents) != 1 {
		t.Errorf("files made: %v", ents)
	}
	// one of them, later: no new one is reserved
	if _, f := newFile(t, p.acme(), "--id", "F-003", "XSS"); f.Meta.ID != "F-003" || len(p.reserved()) != 3 {
		t.Errorf("--id made %s, reserved %v", f.Meta.ID, p.reserved())
	}
	newFails(t, p.acme(), 1, "3 numbers are reserved for you already: F-002, F-003, F-004; at most 20 at a time", "--count", "20")
}

// --id asks no server: the author is the saved login, the sections are those
// of the main clone, or YARS's own in a clone of one engagement.
func TestNewIDOffline(t *testing.T) {
	p := newEnv(t)
	alone := p.engClone("alice")
	write(t, filepath.Join(p.clone, ".yars", "config.yaml"), "sections: [Summary, Proof]\n")
	p.srv.Close()
	host := strings.TrimPrefix(p.url, "http://")
	newFails(t, p.acme(), 3, "could not ask "+host+": ", "XSS")
	newFails(t, p.acme(), 3, `; no number reserved. With a number of your own: yars new --id F-002 "…"`, "XSS")
	if path, f := newFile(t, p.acme(), "--id", "F-014", "XSS"); f.Meta.ID != "F-014" || f.Meta.Author != "alice" || sectionNames(f) != "Summary, Proof" || filepath.Base(filepath.Dir(path)) != "F-014-xss" {
		t.Errorf("%s: %+v, sections %s", path, f.Meta, sectionNames(f))
	}
	if _, f := newFile(t, alone, "--id", "F-014", "XSS"); sectionNames(f) != strings.Join(config.Default().Sections, ", ") {
		t.Errorf("a clone of one engagement: sections %s", sectionNames(f))
	}
}

func TestNewIDTaken(t *testing.T) {
	p := newEnv(t)
	for _, id := range []string{"F-001", "F-1", "F-0001"} {
		newFails(t, p.acme(), 1, "this clone has a finding with the number of "+id+" already", "--id", id, "XSS")
	}
	for _, id := range []string{"", "1", "F-", "F-000", "f-014", "F-014x", "F-1/../../x", "F-" + strings.Repeat("9", 19)} {
		newFails(t, p.acme(), 2, "is not a finding number such as F-014", "--id", id, "XSS")
	}
}

func TestNewTemplate(t *testing.T) {
	p := newEnv(t)
	tpls := filepath.Join(p.clone, ".yars", "templates")
	write(t, filepath.Join(tpls, "xss.md"), "---\ntitle: Cross-site scripting\nseverity: high\n---\n\n## Impact\n\nSessions.\n")
	write(t, filepath.Join(tpls, "broken.md"), "no front matter\n")
	_, f := newFile(t, p.acme(), "--template", "xss", "XSS in search")
	body, _ := f.Section("Impact")
	if m := f.Meta; m.ID != "F-002" || m.Title != "XSS in search" || m.Author != "alice" || m.Severity != "high" || !strings.Contains(body, "Sessions.") || !strings.Contains(f.RawMeta(), "template: xss") {
		t.Errorf("finding %+v\n%s", m, f.Bytes())
	}
	if strings.Contains(f.RawMeta(), store.TemplateCommitKey) {
		t.Errorf("a version of a template that is in no commit:\n%s", f.RawMeta())
	}
	// a committed one: its version is recorded, and its committed text taken
	gitAs(t, p.clone, "alice", "add", ".yars/templates/xss.md")
	gitAs(t, p.clone, "alice", "commit", "-qm", "templates: save xss")
	write(t, filepath.Join(tpls, "xss.md"), "---\ntitle: Cross-site scripting\nseverity: high\n---\n\n## Impact\n\nNot committed.\n")
	_, f = newFile(t, p.acme(), "--id", "F-003", "--template", "xss", "XSS in search")
	body, _ = f.Section("Impact")
	if want := strings.TrimSpace(gitAs(t, p.clone, "alice", "rev-parse", "HEAD")); f.Meta.Extra[store.TemplateCommitKey] != want || !strings.Contains(body, "Sessions.") {
		t.Errorf("want the version %s:\n%s", want, f.Bytes())
	}
	newFails(t, p.acme(), 2, "this clone has no template nosuch", "--template", "nosuch", "XSS")
	newFails(t, p.acme(), 2, "is not a template's name", "--template", "../config", "XSS")
	newFails(t, p.acme(), 2, "template broken: ", "--template", "broken", "XSS")
	newFails(t, p.engClone("alice"), 2, "a template needs the clone of the main repository", "--template", "xss", "XSS")
	if got := p.reserved(); len(got) != 1 {
		t.Errorf("reserved %v", got)
	}
}

// The template's placeholders are filled as on the website, and what cannot
// be filled in spends no number.
func TestNewTemplateFilled(t *testing.T) {
	p := newEnv(t)
	write(t, filepath.Join(p.clone, ".yars", "templates", "xss.md"), "---\ntitle: XSS\nseverity: high\n---\n\n## Impact\n\n{{title}}: {{host}} {{url}} {{client}} {{engagement}}\n")
	write(t, filepath.Join(p.acme(), "engagement.yaml"), "name: ACME web\nclient: ACME\ntype: pentest\n")
	_, f := newFile(t, p.acme(), "--template", "xss", "--host", " api ", "--url", "https://api/x", "XSS in search")
	if body, _ := f.Section("Impact"); strings.TrimSpace(body) != "XSS in search: api https://api/x ACME ACME web" || len(f.Meta.Assets) != 1 || f.Meta.Assets[0] != (finding.Asset{Host: "api", URL: "https://api/x"}) {
		t.Errorf("finding\n%s", f.Bytes())
	}
	if m, ok := store.TemplateFields(f.Meta.Extra[store.TemplateFieldsKey]); !ok || len(m) != 5 {
		t.Errorf("kept %v", m)
	}
	_, f = newFile(t, p.acme(), "--template", "xss", "XSS")
	if body, _ := f.Section("Impact"); strings.TrimSpace(body) != "XSS: {{host}} {{url}} ACME ACME web" || len(f.Meta.Assets) != 0 {
		t.Errorf("nothing typed\n%s", f.Bytes())
	}
	newFails(t, p.acme(), 2, "yars: invalid value: URL needs a scheme and host\n", "--template", "xss", "--url", "api/x", "XSS")
	newFails(t, p.acme(), 2, "yars: template xss: invalid section body: Impact: ", "--template", "xss", "## XSS\t")
	for _, args := range [][]string{{"--host", "api", "XSS"}, {"--url", "https://api/x", "XSS"}, {"--count", "2", "--host", "api"}} {
		newFails(t, p.acme(), 2, "usage: yars new ", args...)
	}
	if got := p.reserved(); len(got) != 2 {
		t.Errorf("reserved %v", got)
	}
}

// A number the clone has a finding with already, made offline, is passed by.
func TestNewSkipsLocalNumber(t *testing.T) {
	p := newEnv(t)
	newFile(t, p.acme(), "--id", "F-002", "Offline")
	newFile(t, p.acme(), "--id", "F-003", "Offline")
	if _, f := newFile(t, p.acme(), "XSS"); f.Meta.ID != "F-004" {
		t.Fatalf("made %s", f.Meta.ID)
	}
	// and not for ever: each try spends a number
	for _, id := range []string{"F-005", "F-006", "F-007", "F-008", "F-009"} {
		newFile(t, p.acme(), "--id", id, "Offline")
	}
	newFails(t, p.acme(), 1, "F-005, F-006, F-007, F-008, F-009 are reserved for you, and this clone has findings with these numbers already", "XSS")
}

func TestNewBadTitleSpendsNothing(t *testing.T) {
	p := newEnv(t)
	for _, title := range []string{"", "  ", "two\nlines", strings.Repeat("a", 201)} {
		newFails(t, p.acme(), 2, "the title must be one line of 1–200 characters", title)
	}
	for _, args := range [][]string{{}, {"two", "titles"}, {"XSS", "--id", "F-009"}, {"--count", "2", "XSS"}, {"--count", "2", "--id", "F-009"}, {"--count", "2", "--template", "x"}} {
		newFails(t, p.acme(), 2, "usage: yars new ", args...)
	}
	for _, n := range []string{"0", "-1", "21"} {
		newFails(t, p.acme(), 2, "--count must be 1 to 20", "--count", n)
	}
	if got := p.reserved(); len(got) != 0 {
		t.Errorf("reserved %v", got)
	}
}

// A refusal is the server's words and exit 1.
func TestNewRefused(t *testing.T) {
	p := newEnv(t)
	d := p.st.DB()
	tok, _, err := auth.NewTokens(d).Create("alice", "alice", db.TokenSpec{Kind: db.TokenGit, Scopes: []string{db.ScopeRead}})
	if err != nil {
		t.Fatal(err)
	}
	gitAs(t, p.acme(), "alice", "remote", "set-url", "origin", withLogin(t, p.url, "alice", tok)+"/git/e/acme")
	newFails(t, p.acme(), 1, "yars: this token cannot create findings\n", "XSS")
	gitAs(t, p.acme(), "alice", "remote", "set-url", "origin", withLogin(t, p.url, "alice", "pw")+"/git/e/acme")
	if err := p.st.Archive("acme", config.User{Username: "dora", Role: "director"}); err != nil {
		t.Fatal(err)
	}
	newFails(t, p.acme(), 1, "yars: the engagement is archived (read only)\n", "XSS")
	if err := d.RemoveMember("acme", "alice"); err != nil {
		t.Fatal(err)
	}
	newFails(t, p.acme(), 1, "yars: "+gitserve.NoEngagement+"\n", "XSS")
	gitAs(t, p.acme(), "alice", "remote", "set-url", "origin", withLogin(t, p.url, "alice", "wrong")+"/git/e/acme")
	newFails(t, p.acme(), 3, ": login refused; no number reserved.", "XSS")
}

// Without a saved login nothing is asked, and nobody is prompted.
func TestNewNoLogin(t *testing.T) {
	p := newEnv(t)
	noUserGit(t)
	gitAs(t, p.acme(), "alice", "remote", "set-url", "origin", p.url+"/git/e/acme")
	newFails(t, p.acme(), 3, "no saved login for ", "XSS")
	newFails(t, p.acme(), 1, "no saved login for ", "--id", "F-014", "XSS")
	gitAs(t, p.acme(), "alice", "remote", "set-url", "origin", "/srv/acme.git")
	newFails(t, p.acme(), 3, "origin is not a YARS engagement", "XSS")
}

// A server of 1.0 hands /reserve to git, which does not know the path: that
// 404 is no refusal.
func TestNewOldServer(t *testing.T) {
	p := newEnv(t)
	u := p.srv.Config.Handler
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// an address the handler does not answer itself
		r.URL.Path = strings.Replace(r.URL.Path, "/reserve", "/reserve-1.0", 1)
		u.ServeHTTP(w, r)
	}))
	defer old.Close()
	resp, err := http.Post(withLogin(t, old.URL, "alice", "pw")+"/git/e/acme/reserve", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	t.Logf("git http-backend: %s %q", resp.Status, body)
	gitAs(t, p.acme(), "alice", "remote", "set-url", "origin", withLogin(t, old.URL, "alice", "pw")+"/git/e/acme")
	newFails(t, p.acme(), 3, ": this server cannot reserve numbers; no number reserved. With a number of your own: ", "XSS")
}

// What the server says becomes a path and a file: an answer that is not what
// was asked for makes neither.
func TestNewHostileAnswer(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, body) }))
	defer srv.Close()
	dir := lintClone(t, withLogin(t, srv.URL, "alice", "pw")+"/git/e/acme")
	answer := func(ids, author, sections string) string {
		return `{"ids":[` + ids + `],"author":` + strconv.Quote(author) + `,"sections":[` + sections + `]}`
	}
	const good = `"Description","Impact"`
	for name, a := range map[string]string{
		"a path":              answer(`"F-1/../../x"`, "alice", good),
		"text after it":       answer(`"F-012-x"`, "alice", good),
		"no number":           answer(`"F-"`, "alice", good),
		"number 0":            answer(`"F-000"`, "alice", good),
		"many zeros":          answer(`"F-`+strings.Repeat("0", 300)+`12"`, "alice", good),
		"no IDs":              answer(``, "alice", good),
		"two for one":         answer(`"F-012","F-013"`, "alice", good),
		"no author":           answer(`"F-012"`, "", good),
		"an author's lines":   answer(`"F-012"`, "alice\nid: x", good),
		"no sections":         answer(`"F-012"`, "alice", ``),
		"a section's lines":   answer(`"F-012"`, "alice", `"Impact\n## More"`),
		"an escape":           answer(`"F-012"`, "alice", `"Impact\u001b[31m"`),
		"1 MiB":               answer(`"F-012"`, "alice", good) + strings.Repeat(" ", 1<<20),
		"a page of a gateway": "<html>Sign in</html>",
		"nothing":             "",
	} {
		t.Run(name, func(t *testing.T) {
			body = a
			newFails(t, dir, 3, "yars: "+strings.TrimPrefix(srv.URL, "http://")+" gave an answer yars cannot read; a number may be reserved for you.\n", "XSS")
			if ents, _ := os.ReadDir(filepath.Dir(dir)); len(ents) != 1 {
				t.Errorf("beside the clone: %v", ents)
			}
		})
	}
	// the same number twice for a count
	body = answer(`"F-012","F-12"`, "alice", good)
	newFails(t, dir, 3, "gave an answer yars cannot read", "--count", "2")
	// and one that is as it should be
	body = answer(`"F-012"`, "alice", good)
	if _, f := newFile(t, dir, "XSS"); f.Meta.ID != "F-012" {
		t.Errorf("made %s", f.Meta.ID)
	}
}

// A refusal's text cannot write to the terminal.
func TestNewRefusalText(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		io.WriteString(w, `{"error":"no\u001b[2J more\nsecond line"}`)
	}))
	defer srv.Close()
	dir := lintClone(t, withLogin(t, srv.URL, "alice", "pw")+"/git/e/acme")
	newFails(t, dir, 1, "yars: no[2J more\n", "XSS")
	// nor can the status, which stands in for a missing text
	raw := rawServer(t, "HTTP/1.1 409 x\x1b[2Jy\r\nContent-Length: 0\r\n\r\n")
	newFails(t, lintClone(t, withLogin(t, raw, "alice", "pw")+"/git/e/acme"), 1, "yars: 409 x[2Jy\n", "XSS")
}

// Once the request went out, a missing answer does not tell whether the server
// has reserved the number: the line does not say that it has not.
func TestNewNoAnswer(t *testing.T) {
	const maybe = "; a number may be reserved for you. With a number of your own: "
	clone := func(url string) string { return lintClone(t, withLogin(t, url, "alice", "pw")+"/git/e/acme") }
	newFails(t, clone(rawServer(t, "")), 3, maybe, "XSS")
	newFails(t, clone(rawServer(t, "HTTP/1.1 200 OK\r\nContent-Length: 90\r\n\r\n{")), 3, maybe, "XSS")
	newFails(t, clone(rawServer(t, "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n\r\n")), 3, ": 504 Gateway Timeout"+maybe, "XSS")
	newFails(t, clone(rawServer(t, "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n")), 3, ": 429 Too Many Requests; no number reserved. ", "XSS")

	// a push there holds the engagement for longer than the command waits
	p := newEnv(t)
	u := p.srv.Config.Handler
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.ServeHTTP(httptest.NewRecorder(), r)
		<-r.Context().Done()
	}))
	defer slow.Close()
	gitAs(t, p.acme(), "alice", "remote", "set-url", "origin", withLogin(t, slow.URL, "alice", "pw")+"/git/e/acme")
	old := newTimeout
	defer func() { newTimeout = old }()
	newTimeout = 2 * time.Second
	newFails(t, p.acme(), 3, ": no answer within 2s"+maybe, "XSS")
	if got := p.reserved(); len(got) != 1 {
		t.Errorf("reserved %v", got)
	}
}

// rawServer answers each request with the bytes of answer and hangs up.
func rawServer(t *testing.T, answer string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		io.WriteString(c, answer)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// Without --data it is the current folder, or the clone that folder is in:
// never the data folder of YARS_DATA.
func TestNewIgnoresYarsData(t *testing.T) {
	p := newEnv(t)
	t.Setenv("YARS_DATA", p.repo.Dir)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Chdir(filepath.Join(p.acme(), "findings"))
	code, out, errOut := yars(t, "", "new", "XSS")
	if code != 0 || !strings.HasSuffix(strings.TrimSpace(out), filepath.Join("clone", "engagements", "acme", "findings", "F-002-xss", "finding.md")) {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(p.repo.Dir, "findings", "F-002-xss")); err == nil {
		t.Error("made in the server's folder")
	}
}

func TestNewWrongFolder(t *testing.T) {
	p := newEnv(t)
	for _, dir := range []string{p.clone, t.TempDir(), filepath.Join(t.TempDir(), "nosuch")} {
		newFails(t, dir, 2, dir+" is not an engagement's clone: run yars new in engagements/<id>", "XSS")
	}
	main := filepath.Dir(filepath.Dir(p.repo.Dir))
	for _, dir := range []string{main, p.repo.Dir} {
		newFails(t, dir, 2, dir+" is in the server's data folder, not a clone", "XSS")
		newFails(t, dir, 2, dir+" is in the server's data folder, not a clone", "--id", "F-014", "XSS")
	}
	if got := p.reserved(); len(got) != 0 {
		t.Errorf("reserved %v", got)
	}
}

// An engagement without a finding has no findings folder in its clone.
func TestNewFirstFinding(t *testing.T) {
	p := newEnv(t)
	dora := config.User{Username: "dora", Role: "director"}
	if err := p.st.CreateEngagement(store.Engagement{ID: "beta", Name: "Beta"}, dora.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "beta")
	gitAs(t, t.TempDir(), "dora", "clone", "-q", withLogin(t, p.url, "dora", "pw")+"/git/e/beta", dst)
	if _, f := newFile(t, dst, "XSS"); f.Meta.ID != "F-001" || f.Meta.Author != "dora" {
		t.Fatalf("made %+v", f.Meta)
	}
	gitAs(t, dst, "dora", "add", "findings")
	gitAs(t, dst, "dora", "commit", "-qm", "F-001: create")
	gitAs(t, dst, "dora", "push", "-q")
}
