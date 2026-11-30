package web

import (
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

// teamConfig commits a config.yaml with a comment and another key, as a team
// keeps one, and checks.max_running n.
func (e *env) teamConfig(t *testing.T, n int) {
	t.Helper()
	body := "# the team's settings\nbase_url: https://yars.example.com # where people open it\nchecks:\n    max_running: " + strconv.Itoa(n) + "\n"
	err := e.srv.Store.EditSettings("config: test", gitrepo.Author{Name: "t", Email: "t@t"}, func(func(string) ([]byte, error)) ([]store.SettingsFile, error) {
		return []store.SettingsFile{{Path: configRel, Data: []byte(body)}}, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.Store.ReloadConfig(); err != nil {
		t.Fatal(err)
	}
}

// The Setting table of Admin › Rules has the row Check runs at once: its
// number in a field of fixed width, Save in the action column, an empty
// error slot.
func TestMaxRunningRow(t *testing.T) {
	e := setup(t)
	e.rules(t, noneRule, nil)
	tbl := between(e.do(t, "dora", "GET", "/admin/rules", nil, nil).Body.String(), `<table class="table ruletable settingtable">`, "</table>")
	for _, want := range []string{">Check runs at once<", `<form id="maxrun" method="post" action="/admin/rules/max-running" hidden></form>`,
		`<input class="numin" type="number" name="max_running" form="maxrun" min="1" max="32" value="4" aria-label="Check runs at once" required>`,
		`<button class="btn save sm w96" form="maxrun">Save</button>`, `<span class="pstate error" title=""></span>`} {
		if !strings.Contains(tbl, want) {
			t.Fatalf("the row lacks %q:\n%s", want, tbl)
		}
	}
	if strings.Contains(tbl, "style=") {
		t.Fatal("inline style")
	}
}

// An admin saves the number: config.yaml in git takes it in the admin's
// commit, with the other keys and the comment kept, the server uses it at
// once (a queued check starts), and Admin › Activity has a row.
func TestMaxRunningSave(t *testing.T) {
	e := setupSerial(t)
	e.rules(t, noneRule, nil)
	e.teamConfig(t, 1)
	// one check runs and holds the only place, a second one waits
	st := e.srv.Store
	l := &holdLinter{release: make(chan struct{})}
	st.Linter = l
	t.Cleanup(func() { close(l.release); st.WaitChecks() })
	other, err := st.CreateFinding("acme", "Reflected XSS", e.authorOf(wAlice))
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{fdir, other.Dir} {
		if _, err := st.StartCheck("acme", dir, wAlice); err != nil {
			t.Fatal(err)
		}
	}
	waitUntil(t, "the first check to run", func() bool { return l.in.Load() == 1 })
	if rec := e.do(t, "dora", "POST", "/admin/rules/max-running", url.Values{"max_running": {"2"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("save %d:\n%s", rec.Code, rec.Body.String())
	}
	// the waiting check starts without a restart
	waitUntil(t, "the queued check to start", func() bool { return l.in.Load() == 2 })
	raw, err := os.ReadFile(filepath.Join(e.dir, ".yars", "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"max_running: 2\n", "# the team's settings", "base_url: https://yars.example.com # where people open it"} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("config.yaml lacks %q:\n%s", want, raw)
		}
	}
	out, err := exec.Command("git", "-C", e.dir, "log", "-1", "--format=%an %s", "--", ".yars/config.yaml").Output()
	if err != nil || strings.TrimSpace(string(out)) != "dora config: checks.max_running" {
		t.Fatalf("the commit: %q %v", out, err)
	}
	if out, _ := exec.Command("git", "-C", e.dir, "status", "--porcelain", "--", ".yars/config.yaml").Output(); len(out) != 0 {
		t.Fatalf("config.yaml is not committed: %s", out)
	}
	if n := e.srv.Store.Config().Checks.MaxRunning; n != 2 {
		t.Fatalf("the server runs %d at once", n)
	}
	audit, _ := e.srv.Store.DB().AuditLog(10)
	found := false
	for _, a := range audit {
		if a.Action == "setting.max_running" {
			found = found || (a.Actor == "dora" && a.Detail == "1 → 2")
		}
	}
	if !found {
		t.Fatalf("audit %+v", audit)
	}
	if tbl := between(e.do(t, "dora", "GET", "/admin/rules", nil, nil).Body.String(), `<table class="table ruletable settingtable">`, "</table>"); !strings.Contains(tbl, `value="2"`) {
		t.Fatalf("the page shows another number:\n%s", tbl)
	}
	// the same number again makes no commit
	head := func() string {
		out, _ := exec.Command("git", "-C", e.dir, "rev-parse", "HEAD").Output()
		return string(out)
	}
	was := head()
	if rec := e.do(t, "dora", "POST", "/admin/rules/max-running", url.Values{"max_running": {"2"}}, nil); rec.Code != http.StatusSeeOther || head() != was {
		t.Fatalf("the same number: %d, a commit made", rec.Code)
	}
}

// A number out of the page's range, or no number, is refused with words in
// the row's slot, and nothing is written; only an admin may save.
func TestMaxRunningRefused(t *testing.T) {
	e := setupSerial(t)
	e.rules(t, noneRule, nil)
	e.teamConfig(t, 4)
	head := func() string {
		out, _ := exec.Command("git", "-C", e.dir, "rev-parse", "HEAD").Output()
		return string(out)
	}
	was := head()
	for _, v := range []string{"0", "33", "x", "", "-1"} {
		rec := e.do(t, "dora", "POST", "/admin/rules/max-running", url.Values{"max_running": {v}}, nil)
		tbl := between(rec.Body.String(), `<table class="table ruletable settingtable">`, "</table>")
		if rec.Code != http.StatusBadRequest || !strings.Contains(tbl, `<span class="pstate error" title="1 to 32">1 to 32</span>`) {
			t.Fatalf("%q: %d\n%s", v, rec.Code, tbl)
		}
	}
	// a director without the admin flag, and the others
	if err := e.srv.Store.DB().AddUser(config.User{Username: "dirk", Role: "director", PasswordHash: pwHash}); err != nil {
		t.Fatal(err)
	}
	tok, ok := e.srv.Auth.Login("dirk", "pw")
	if !ok {
		t.Fatal("login")
	}
	e.toks["dirk"] = tok
	for _, u := range []string{"dirk", "alice", "bob"} {
		if rec := e.do(t, u, "POST", "/admin/rules/max-running", url.Values{"max_running": {"8"}}, nil); rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Fatalf("%s: %d", u, rec.Code)
		}
	}
	if head() != was || e.srv.Store.Config().Checks.MaxRunning != 4 {
		t.Fatal("a refused save changed something")
	}
}
