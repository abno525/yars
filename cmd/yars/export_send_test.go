package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

// jiraFixture is exportFixture with F-002 complete too and a Jira destination
// whose requests on answers first (true: it has answered). run is yars export
// to it; base is its address.
func jiraFixture(t *testing.T, on func(st *store.Store, w http.ResponseWriter, r *http.Request) bool) (dir string, d *db.DB, st *store.Store, k *tracker, base string, run func(args ...string) (int, string, error)) {
	t.Helper()
	dir = exportFixture(t)
	d = openDB(t, dir)
	if err := d.TxFor("acme", func(tx *db.Tx) error { return tx.PutState("acme", "F-002", db.State{Status: "complete"}) }); err != nil {
		t.Fatal(err)
	}
	repo, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st = store.New(repo, config.Default(), d)
	k = &tracker{files: map[string][]string{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if on == nil || !on(st, w, r) {
			k.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	base = strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	yaml := "name: Jira\ntype: jira\njira:\n    base_url: " + base + "\n    project: PEN\n    user_env: JIRA_U\n    token_env: JIRA_T\n"
	if err := os.WriteFile(filepath.Join(dir, ".yars", "exporters", "jira.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("JIRA_U", "bot")
	t.Setenv("JIRA_T", "tok")
	return dir, d, st, k, base, func(args ...string) (int, string, error) {
		var log bytes.Buffer
		code, err := cmdExport(append([]string{"--data", dir, "--exporter", "jira"}, args...), &log)
		return code, log.String(), err
	}
}

// audited is the details of the exports in the audit log.
func audited(t *testing.T, d *db.DB) (details []string) {
	t.Helper()
	l, err := d.AuditLog(100)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range l {
		if a.Action == "export" {
			details = append(details, a.Detail)
		}
	}
	return details
}

// newIssue says whether r makes an issue.
func newIssue(r *http.Request) bool {
	return r.Method == "POST" && r.URL.Path == "/rest/api/2/issue"
}

// Nothing of an archived engagement goes to a service, as on the website. A
// file can still be made of it, but not with --mark, which is refused first.
func TestExportCLIArchived(t *testing.T) {
	dir, _, st, k, _, run := jiraFixture(t, nil)
	if err := st.Archive("acme", config.User{Username: "dora", Role: "director"}); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"acme"}, {"--mark", "--as", "dora", "acme", "F-001"}} {
		if code, log, err := run(args...); code != 2 || err == nil || err.Error() != "the engagement is archived (read only)" || log != "" || len(k.calls) != 0 {
			t.Errorf("%v: code %d, %v\n%s\ncalls %v", args, code, err, log, k.calls)
		}
	}
	out := filepath.Join(t.TempDir(), "r.html")
	args := []string{"--data", dir, "--exporter", "confluence", "--out", out}
	var log bytes.Buffer
	if code, err := cmdExport(append(args, "--mark", "--as", "dora", "acme"), &log); code != 2 || err == nil || err.Error() != "the engagement is archived (read only)" {
		t.Errorf("a file with --mark: code %d, %v\n%s", code, err, log.String())
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("the file was made before --mark was refused")
	}
	if code, err := cmdExport(append(args, "acme"), &log); code != 0 || err != nil {
		t.Errorf("a file: code %d, %v\n%s", code, err, log.String())
	}
}

// A finding that Jira refuses stops neither the others nor the marks and the
// audit line of those that arrived; the command ends with 1.
func TestExportCLIGoesOnAfterAFailure(t *testing.T) {
	n := 0
	_, d, _, _, base, run := jiraFixture(t, func(_ *store.Store, w http.ResponseWriter, r *http.Request) bool {
		if newIssue(r) {
			if n++; n == 1 {
				w.WriteHeader(500)
				return true
			}
		}
		return false
	})
	code, log, err := run("--mark", "--as", "dora", "acme")
	if code != 1 || err == nil || !strings.Contains(err.Error(), "jira F-001 failed: HTTP 500") {
		t.Errorf("code %d, %v", code, err)
	}
	if log != "published: "+base+"/browse/PEN-1\nmarked reported F-002\n" {
		t.Errorf("the output:\n%s", log)
	}
	one, _ := d.State("acme", "F-001")
	two, _ := d.State("acme", "F-002")
	if one.Status != "complete" || two.Status != "reported" {
		t.Errorf("F-001 %s, F-002 %s", one.Status, two.Status)
	}
	if a := audited(t, d); len(a) != 1 || a[0] != "jira, 2 findings" { // of the send, as on the website; the history has who failed
		t.Errorf("audit %q", a)
	}
}

// When Jira asks for a pause the rest is not tried, and is named.
func TestExportCLIStopsAtAPause(t *testing.T) {
	n := 0
	_, d, _, _, _, run := jiraFixture(t, func(_ *store.Store, w http.ResponseWriter, r *http.Request) bool {
		if newIssue(r) {
			n++
			w.WriteHeader(429)
			return true
		}
		return false
	})
	code, log, err := run("--mark", "--as", "dora", "acme")
	if code != 1 || err == nil || !strings.Contains(err.Error(), "HTTP 429") || !strings.Contains(err.Error(), "F-002 is not sent: the service asked for a pause") || n != 1 || log != "" {
		t.Errorf("code %d, %v, %d requests\n%s", code, err, n, log)
	}
	if a := audited(t, d); len(a) != 1 || a[0] != "jira, 2 findings" {
		t.Errorf("audit %q", a)
	}
}

// Each finding is read again when its turn comes, and one that changed while
// it was sent is not marked reported.
func TestExportCLIChangedMeanwhile(t *testing.T) {
	dora := config.User{Username: "dora", Role: "director"}
	const f1, f2 = "F-001-sql-injection", "F-002-open-redirect"
	for what, c := range map[string]struct {
		change      func(st *store.Store) error // while F-001 is sent
		issues      int
		log, errHas string // of the result
	}{
		"text of the one that is sent": {func(st *store.Store) error { return st.UpdateSection("acme", f1, "Impact", "Corrected.", "", dora) },
			2, "not marked F-001: the finding changed while it was sent\nmarked reported F-002\n", ""},
		"text of the next one": {func(st *store.Store) error { return st.UpdateSection("acme", f2, "Impact", "Corrected.", "", dora) },
			2, "marked reported F-001\nmarked reported F-002\n", ""},
		"the next one reopened": {func(st *store.Store) error {
			return st.DB().TxFor("acme", func(tx *db.Tx) error { return tx.PutState("acme", "F-002", db.State{Status: "verification"}) })
		}, 1, "marked reported F-001\n", "F-002 is not sent: it is verification"},
		"archived": {func(st *store.Store) error { return st.Archive("acme", dora) },
			1, "not marked F-001: the engagement is archived (read only)\n", "F-002 is not sent: the engagement is archived (read only)"},
	} {
		t.Run(what, func(t *testing.T) {
			done := false
			_, _, _, k, _, run := jiraFixture(t, func(st *store.Store, _ http.ResponseWriter, r *http.Request) bool {
				if newIssue(r) && !done {
					done = true
					if err := c.change(st); err != nil {
						t.Errorf("the change: %v", err)
					}
				}
				return false
			})
			code, log, err := run("--mark", "--as", "dora", "acme")
			if (err != nil) != (c.errHas != "") || (err != nil && !strings.Contains(err.Error(), c.errHas)) || len(k.keys) != c.issues || !strings.HasSuffix(log, c.log) {
				t.Errorf("code %d, %v, issues %v\n%s", code, err, k.keys, log)
			}
			if bad := c.errHas != "" || strings.Contains(c.log, "not marked"); bad != (code == 1) || (!bad && code != 0) {
				t.Errorf("code %d", code)
			}
		})
	}
}

// --mark with an account that is disabled is refused before anything is sent.
func TestExportCLIDisabledAccount(t *testing.T) {
	_, d, _, k, _, run := jiraFixture(t, nil)
	if err := d.SetDisabled("dora", true); err != nil {
		t.Fatal(err)
	}
	if code, log, err := run("--mark", "--as", "dora", "acme"); code != 2 || err == nil || err.Error() != "the account is disabled or deleted" || log != "" || len(k.calls) != 0 {
		t.Errorf("code %d, %v\n%s\ncalls %v", code, err, log, k.calls)
	}
	if a := audited(t, d); len(a) != 0 {
		t.Errorf("audit %q", a)
	}
}

// A lead of the engagement marks what is exported, as on the website; the
// account's own role does not count there.
func TestExportCLILeadMarks(t *testing.T) {
	_, d, st, _, _, run := jiraFixture(t, nil)
	if err := d.AddUser(config.User{Username: "lee", Role: "pentester"}); err != nil {
		t.Fatal(err)
	}
	if err := d.AddMembers("acme", "lee"); err != nil {
		t.Fatal(err)
	}
	if code, _, err := run("--mark", "--as", "lee", "acme"); code != 2 || err == nil || err.Error() != "--mark needs --as <a director or a lead of acme>: lee is a pentester" {
		t.Errorf("no lead: code %d, %v", code, err)
	}
	if err := st.SetMemberRole("acme", "lee", store.MemberLead, config.User{Username: "dora", Role: "director"}); err != nil {
		t.Fatal(err)
	}
	if code, log, err := run("--mark", "--as", "lee", "acme", "F-001"); code != 0 || err != nil || !strings.HasSuffix(log, "marked reported F-001\n") {
		t.Errorf("a lead: code %d, %v\n%s", code, err, log)
	}
}
