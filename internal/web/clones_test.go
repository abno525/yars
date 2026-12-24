package web

import (
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

var doraGit = gitrepo.Author{Name: "dora", Email: "dora@yars.local"}

func newEng(t *testing.T, e *env, id string, team ...string) {
	t.Helper()
	if err := e.srv.Store.CreateEngagement(store.Engagement{ID: id, Name: id}, doraGit); err != nil {
		t.Fatal(err)
	}
	for _, u := range team {
		if err := e.srv.Store.DB().AddMembers(id, u); err != nil {
			t.Fatal(err)
		}
	}
}

// setClones switches Other engagements in clones as the page's form does.
func setClones(t *testing.T, e *env, v string) {
	t.Helper()
	if rec := e.do(t, "dora", "POST", "/admin/system/clones", url.Values{"clones": {v}}, nil); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/admin/system#clones" {
		t.Fatalf("clones=%s: %d %s", v, rec.Code, rec.Header().Get("Location"))
	}
}

func TestClonesSwitch(t *testing.T) {
	e := setup(t)
	on := regexp.MustCompile(`name="clones" value="(\w+)" checked><span>(\w+)</span>`)
	shows := func(value, label string) {
		t.Helper()
		b := e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String()
		if m := on.FindAllStringSubmatch(b, -1); len(m) != 1 || m[0][1] != value || m[0][2] != label {
			t.Fatalf("the page shows %q, want %s", m, label)
		}
		if i, j := strings.Index(b, `id="clones"`), strings.Index(b, "<h2>Operations</h2>"); i < 0 || j < i {
			t.Fatalf("the Git panel at %d, Operations at %d", i, j)
		}
	}
	shows("shown", "Shown") // a data folder without the setting
	setClones(t, e, "hidden")
	shows("hidden", "Hidden")
	setClones(t, e, "hidden")
	rows := func() (out []string) {
		l, err := e.srv.Store.DB().AuditLog(50)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range l {
			if a.Action == "setting.clones" {
				out = append(out, a.Actor+" "+a.Detail)
			}
		}
		return out
	}
	if r := rows(); len(r) != 1 || r[0] != "dora hidden" {
		t.Fatalf("audit rows %q", r)
	}
	for _, bad := range []string{"", "on", "Hidden"} {
		if rec := e.do(t, "dora", "POST", "/admin/system/clones", url.Values{"clones": {bad}}, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("clones=%q: %d", bad, rec.Code)
		}
	}
	e.addUser(t, config.User{Username: "dirk", Role: "director"})
	if rec := e.do(t, "dirk", "POST", "/admin/system/clones", url.Values{"clones": {"shown"}}, nil); rec.Code != http.StatusForbidden {
		t.Errorf("a director who is no admin: %d", rec.Code)
	}
	shows("hidden", "Hidden")
	setClones(t, e, "shown")
	shows("shown", "Shown")
	if r := rows(); len(r) != 2 || r[0] != "dora shown" {
		t.Fatalf("audit rows %q", r)
	}

	// the simple workflow: everyone sees every engagement
	s := setupSimple(t)
	if b := s.do(t, "anna", "GET", "/admin/system", nil, nil).Body.String(); strings.Contains(b, "clones") || !strings.Contains(b, "<h2>Operations</h2>") {
		t.Errorf("the simple workflow's System page:\n%s", b)
	}
	if rec := s.do(t, "anna", "POST", "/admin/system/clones", url.Values{"clones": {"hidden"}}, nil); rec.Code != http.StatusNotFound {
		t.Errorf("the simple workflow: %d", rec.Code)
	}
}

// With the engagements of others hidden, git gives every account what it may
// fetch and nothing else: one command for all of them.
func TestEngagementsCloneCommandHidden(t *testing.T) {
	e := setup(t)
	e.srv.Git = http.NotFoundHandler()
	newEng(t, e, "beta", "bob")
	if err := e.srv.Store.DB().RemoveMember("acme", "carol"); err != nil {
		t.Fatal(err)
	}
	setClones(t, e, "hidden")
	line := regexp.MustCompile(`<span class="flabel">([^<]*)</span>\s*<div class="codeline"><code id="git-all">([^<]*)</code>`)
	for user, label := range map[string]string{"dora": "Everything", "alice": "Your engagements", "bob": "Your engagements", "carol": "Your engagements"} {
		want := "git clone --recurse-submodules http://example.com/git/yars && cd yars &&\ngit submodule foreach -q git switch -q main"
		if got := cloneCmd(t, e.do(t, user, "GET", "/engagements", nil, nil).Body.String()); got != want {
			t.Errorf("%s:\n%s", user, got)
		}
		m := line.FindStringSubmatch(e.do(t, user, "GET", "/docs/git", nil, nil).Body.String())
		if m == nil || m[1] != label || m[2] != "git clone --recurse-submodules http://"+user+"@example.com/git/yars findings &amp;&amp; cd findings" {
			t.Errorf("%s, Developers: %q", user, m)
		}
	}
}

// pageClone runs the Clone panel's command as user's page shows it and
// returns the clone with a git that signs in as user.
func pageClone(t *testing.T, e *env, addr, user string) (string, func(dir string, args ...string) (string, error)) {
	t.Helper()
	gitEnv := gitAs(t, addr, user)
	work := t.TempDir()
	text := panelCmd(t, e, addr, user)
	sh := exec.Command("sh", "-e", "-c", text)
	sh.Dir, sh.Env = work, gitEnv
	if out, err := sh.CombinedOutput(); err != nil {
		t.Fatalf("%s's command failed: %v\n%s\n%s", user, err, text, out)
	}
	return filepath.Join(work, "yars"), func(dir string, args ...string) (string, error) { return gitIn(gitEnv, dir, args...) }
}

// The one command, run as the page shows it, and the life of such a clone:
// pulls, a new engagement, one the account is taken off (docs/git.md).
func TestCloneCommandRunsHidden(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	newEng(t, e, "beta")
	if err := st.DB().RemoveMember("acme", "carol"); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(e.dir, ".yars"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.dir, ".yars", "config.yaml"), []byte("severities: [critical, high, medium, low, info]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := st.Repo().Commit([]string{".yars/config.yaml"}, "config", doraGit); err != nil {
		t.Fatal(err)
	}
	st.Invalidate("")
	setClones(t, e, "hidden")
	addr := serveGit(t, e)
	clone, git := pageClone(t, e, addr, "alice")
	run := func(dir string, args ...string) string {
		t.Helper()
		out, err := git(dir, args...)
		if err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return out
	}
	file := func(parts ...string) bool {
		_, err := os.Stat(filepath.Join(append([]string{clone}, parts...)...))
		return err == nil
	}
	acme := filepath.Join(clone, "engagements", "acme")
	if b := run(acme, "branch", "--show-current"); b != "main" || !file("engagements", "acme", "engagement.yaml") || file("engagements", "beta") {
		t.Fatalf("alice's clone: acme on %q, beta there %v", b, file("engagements", "beta"))
	}
	carols, _ := pageClone(t, e, addr, "carol")
	if _, err := os.Stat(filepath.Join(carols, ".yars", "config.yaml")); err != nil {
		t.Errorf("carol, on no team: %v", err)
	}
	move := func(engs ...string) {
		t.Helper()
		for _, id := range engs {
			if _, err := st.CreateFinding(id, "XSS", doraGit); err != nil {
				t.Fatal(err)
			}
		}
	}
	atTip := func(id string) {
		t.Helper()
		want, err := st.EngHead(id)
		if err != nil {
			t.Fatal(err)
		}
		if got := run(filepath.Join(clone, "engagements", id), "rev-parse", "HEAD"); got != want {
			t.Fatalf("%s at %s, the server at %s", id, got, want)
		}
	}
	each := []string{"submodule", "foreach", "-q", "git", "pull", "-q"}
	move("acme", "beta")
	run(clone, "pull", "-q")
	run(clone, each...)
	atTip("acme")

	newEng(t, e, "gamma", "alice")
	run(clone, "pull", "-q")
	run(clone, "submodule", "update", "--init", "engagements/gamma")
	run(clone, "submodule", "foreach", "-q", "git", "switch", "-q", "main")
	atTip("gamma")
	// another clone, which has not seen gamma's next move
	behind, _ := pageClone(t, e, addr, "alice")
	move("gamma")
	run(clone, "pull", "-q")
	run(clone, each...)

	if err := st.DB().RemoveMember("gamma", "alice"); err != nil {
		t.Fatal(err)
	}
	move("acme", "gamma")
	run(clone, "pull", "-q")
	run(clone, each...)
	atTip("acme")
	if !file("engagements", "gamma", "engagement.yaml") {
		t.Error("the pull took alice's files of gamma")
	}
	// git may try to fetch gamma once, for the move this clone has not seen
	out, err := git(behind, "pull", "-q")
	t.Logf("the clone that was behind: %v\n%s", err, out)
	if err != nil {
		run(behind, "pull", "-q", "--no-recurse-submodules")
	}
	run(behind, "pull", "-q")
	if got, want := run(behind, "rev-parse", "HEAD"), run(clone, "rev-parse", "HEAD"); got != want {
		t.Errorf("the clone that was behind is at %s, want %s", got, want)
	}
	// a new clone has no gamma, and the folder can go
	if err := os.RemoveAll(filepath.Join(clone, "engagements", "gamma")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(clone, ".git", "modules", "engagements", "gamma")); err != nil {
		t.Fatal(err)
	}
	move("acme", "gamma")
	run(clone, "pull", "-q")
	run(clone, each...)
	if out := run(clone, "status", "--porcelain", "--ignore-submodules=all"); out != "" {
		t.Errorf("the clone is not clean:\n%s", out)
	}
}

// wayOut checks a clone whose history is not the server's any more: a pull
// stops, the two commands of docs/git.md repair it, and what is not pushed
// yet in an engagement stays.
func wayOut(t *testing.T, clone string, git func(dir string, args ...string) (string, error)) {
	t.Helper()
	acme := filepath.Join(clone, "engagements", "acme")
	run := func(dir string, args ...string) string {
		t.Helper()
		out, err := git(dir, args...)
		if err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return out
	}
	run(acme, "-c", "user.name=alice", "-c", "user.email=alice@yars.local", "commit", "-q", "--allow-empty", "-m", "not pushed")
	mine := run(acme, "rev-parse", "HEAD")
	changed := filepath.Join(acme, "engagement.yaml")
	if err := os.WriteFile(changed, []byte("name: mine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, how := range [][]string{nil, {"-c", "pull.rebase=false"}, {"-c", "pull.ff=only"}} {
		out, err := git(clone, append(how, "pull", "-q")...)
		if err == nil {
			t.Fatalf("git %v pull passed:\n%s", how, out)
		}
		t.Logf("git %v pull:\n%s", how, out)
	}
	// a pull that rebases takes the new history when git knows from its
	// reflog that the old commits are the server's; the two commands work
	// after it either way
	out, err := git(clone, "-c", "pull.rebase=true", "pull", "-q")
	t.Logf("git -c pull.rebase=true pull: %v\n%s\nthen %s", err, out, run(clone, "status", "-sb", "--ignore-submodules=all"))
	run(clone, "fetch", "-q")
	run(clone, "reset", "-q", "--hard", "origin/main")
	if got := run(acme, "rev-parse", "HEAD"); got != mine {
		t.Errorf("the commit that is not pushed: acme at %s, want %s", got, mine)
	}
	if b, _ := os.ReadFile(changed); string(b) != "name: mine\n" {
		t.Errorf("the changed file: %q", b)
	}
	run(clone, "pull", "-q")
}

func gitmodules(t *testing.T, clone string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(clone, ".gitmodules"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestOldCloneToView(t *testing.T) {
	e := setup(t)
	newEng(t, e, "secret-client")
	addr := serveGit(t, e)
	clone, git := pageClone(t, e, addr, "alice")
	if !strings.Contains(gitmodules(t, clone), "secret-client") {
		t.Fatal("with Shown the clone does not name the other engagement: this test shows nothing")
	}
	setClones(t, e, "hidden")
	wayOut(t, clone, git)
	if gm := gitmodules(t, clone); strings.Contains(gm, "secret-client") || !strings.Contains(gm, "engagements/acme") {
		t.Errorf(".gitmodules:\n%s", gm)
	}
}

func TestRoleChangeSameWayOut(t *testing.T) {
	e := setup(t)
	newEng(t, e, "beta")
	setClones(t, e, "hidden")
	addr := serveGit(t, e)
	clone, git := pageClone(t, e, addr, "alice")
	if rec := e.do(t, "dora", "POST", "/admin/users/alice/role", url.Values{"role": {"director"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("role: %d %s", rec.Code, rec.Body)
	}
	if u, ok := auth.New(e.srv.Store.DB()).Lookup("alice"); !ok || !e.srv.Store.SeesAll(u) {
		t.Fatalf("alice after the change: %+v", u)
	}
	wayOut(t, clone, git)
	if gm := gitmodules(t, clone); !strings.Contains(gm, "engagements/beta") {
		t.Errorf(".gitmodules of a director:\n%s", gm)
	}
}
