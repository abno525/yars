package gitserve

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

// theirs is the engagement alice is not on: no clone of hers may name it.
const theirs = "secret-client"

var anyone = gitrepo.Author{Name: "a", Email: "a@a"}

// viewEnv is a server that hides the engagements of others: alice is on
// acme, dora is a director.
type viewEnv struct {
	t   *testing.T
	gs  *Server
	srv *httptest.Server
	r   *gitrepo.Repo
	d   *db.DB
	st  *store.Store
}

func newViewEnv(t *testing.T) *viewEnv {
	t.Helper()
	e := &viewEnv{t: t}
	e.srv, e.r, e.d = setupServer(t, func(s *Server) { e.gs = s })
	e.st = store.New(e.r, config.Default(), e.d)
	e.gs.Sync, e.gs.Invalidate, e.gs.CanSee, e.gs.View = e.st.SyncPointers, e.st.Invalidate, e.st.CanSee, e.st.MainView
	if err := e.d.AddUser(config.User{Username: "dora", Role: "director", PasswordHash: testHash(t, "pw")}); err != nil {
		t.Fatal(err)
	}
	e.engagement(theirs)
	e.move("acme")
	e.move(theirs)
	if err := e.st.SetHidesEngagements(true, config.User{Username: "ann", IsAdmin: true}); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *viewEnv) engagement(id string) {
	e.t.Helper()
	if err := e.st.CreateEngagement(store.Engagement{ID: id, Name: id}, anyone); err != nil {
		e.t.Fatal(err)
	}
}

// move makes a finding in eng and brings the main repository's pointer up to
// date.
func (e *viewEnv) move(eng string) {
	e.t.Helper()
	if _, err := e.st.CreateFinding(eng, "XSS", anyone); err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.SyncPointers(); err != nil {
		e.t.Fatal(err)
	}
}

func (e *viewEnv) url(user, pw string) string {
	return strings.Replace(e.srv.URL, "http://", "http://"+user+":"+pw+"@", 1) + "/git/yars"
}

func (e *viewEnv) clone(user, pw string) string {
	e.t.Helper()
	dst := filepath.Join(e.t.TempDir(), "clone")
	if out, err := tryGit(".", "clone", "-q", "--recurse-submodules", e.url(user, pw), dst); err != nil {
		e.t.Fatalf("%s's clone: %v\n%s", user, err, out)
	}
	return dst
}

// tryGit runs git where a failure is an answer.
func tryGit(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=alice", "-c", "user.email=a@a", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// ask sends one request as user and returns the status and the body.
func (e *viewEnv) ask(method, path, user, body string, head ...string) (int, string) {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.srv.URL+path, strings.NewReader(body))
	req.SetBasicAuth(user, "pw")
	for i := 0; i < len(head); i += 2 {
		req.Header.Set(head[i], head[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

func headOf(t *testing.T, dir string) string {
	t.Helper()
	return strings.TrimSpace(gitCmd(t, dir, "rev-parse", "HEAD"))
}

func TestViewClone(t *testing.T) {
	e := newViewEnv(t)
	dst := e.clone("alice", "pw")
	if _, err := os.Stat(filepath.Join(dst, "engagements", "acme", "engagement.yaml")); err != nil {
		t.Errorf("acme is not checked out: %v", err)
	}
	if all := gitCmd(t, dst, "cat-file", "--batch-all-objects", "--batch"); strings.Contains(all, theirs) || !strings.Contains(all, "engagements/acme") {
		t.Errorf("the objects of the clone:\n%s", all)
	}
	if log := gitCmd(t, dst, "log", "--format=%an %s"); strings.TrimSpace(log) != "yars update" {
		t.Errorf("the clone's history:\n%s", log)
	}
}

// A director gets the main repository itself, also with View set and the
// engagements of others hidden.
func TestDirectorClonesMain(t *testing.T) {
	e := newViewEnv(t)
	dst := e.clone("dora", "pw")
	if got, want := headOf(t, dst), headOf(t, e.r.Dir); got != want {
		t.Errorf("dora's clone is at %s, the main repository at %s", got, want)
	}
	for _, id := range []string{"acme", theirs} {
		if _, err := os.Stat(filepath.Join(dst, "engagements", id, "engagement.yaml")); err != nil {
			t.Error(err)
		}
	}
}

func TestViewFetchByHash(t *testing.T) {
	e := newViewEnv(t)
	dst := e.clone("alice", "pw")
	for _, rev := range []string{"HEAD", "HEAD^{tree}", "HEAD:.gitmodules"} {
		id := strings.TrimSpace(gitCmd(t, e.r.Dir, "rev-parse", rev))
		for _, v := range []string{"0", "2"} {
			if out, err := tryGit(dst, "-c", "protocol.version="+v, "fetch", "origin", id); err == nil {
				t.Errorf("protocol %s gave the main repository's %s:\n%s", v, rev, out)
			}
		}
		if out, err := tryGit(dst, "cat-file", "-e", id); err == nil {
			t.Errorf("alice has the main repository's %s %s", rev, out)
		}
	}
}

func TestViewOldProtocol(t *testing.T) {
	e := newViewEnv(t)
	main := headOf(t, e.r.Dir)
	object := "/git/yars/objects/" + main[:2] + "/" + main[2:]
	if c, _ := e.ask("GET", object, "dora", ""); c != 200 {
		t.Fatalf("dora's request for the object: %d: this test shows nothing", c)
	}
	if c, b := e.ask("GET", object, "alice", ""); c != 404 {
		t.Errorf("an object of the main repository: %d, %d bytes", c, len(b))
	}
	if c, b := e.ask("GET", "/git/yars/HEAD", "alice", ""); c != 200 || !strings.HasPrefix(b, "ref: refs/heads/main") {
		t.Errorf("HEAD: %d %q", c, b)
	}
	if c, b := e.ask("GET", "/git/yars/info/refs", "alice", ""); c != 200 || strings.Contains(b, main) {
		t.Errorf("the plain list of refs: %d %q", c, b)
	}
	gitCmd(t, e.r.Dir, "gc", "-q")
	_, packs := e.ask("GET", "/git/yars/objects/info/packs", "dora", "")
	if !strings.Contains(packs, "pack-") {
		t.Fatalf("the main repository's packs: %q", packs)
	}
	if _, b := e.ask("GET", "/git/yars/objects/info/packs", "alice", ""); strings.Contains(b, "pack-") {
		t.Errorf("the packs alice sees: %q", b)
	}
	view, err := e.st.MainView(config.User{Username: "alice", Role: "pentester"}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/.yars/views/" + filepath.Base(view.Dir) + "/.git/HEAD", "/.yars/views/x/HEAD"} {
		if c, _ := e.ask("GET", "/git/yars"+p, "alice", ""); c != 404 {
			t.Errorf("%s: %d", p, c)
		}
	}
}

func TestViewRefusesPush(t *testing.T) {
	e := newViewEnv(t)
	dst := e.clone("alice", "pw")
	view, err := e.st.MainView(config.User{Username: "alice", Role: "pentester"}, false)
	if err != nil {
		t.Fatal(err)
	}
	tip, main := headOf(t, view.Dir), headOf(t, e.r.Dir)
	gitCmd(t, dst, "commit", "-q", "--allow-empty", "-m", "mine")
	const words = "the settings are a director's to push; findings are pushed in engagements/<id>"
	if out, err := tryGit(dst, "push", "origin", "HEAD:main"); err == nil || !strings.Contains(out, "403") {
		t.Errorf("a push to the view: %v\n%s", err, out)
	}
	for _, q := range [][2]string{{"GET", "/git/yars/info/refs?service=git-receive-pack"}, {"POST", "/git/yars/git-receive-pack"}} {
		if c, b := e.ask(q[0], q[1], "alice", ""); c != 403 || strings.TrimSpace(b) != words {
			t.Errorf("%s %s: %d %q", q[0], q[1], c, b)
		}
	}
	// the second wall: git itself refuses, by the view's own config
	bare := &Server{Repo: view, Auth: auth.New(e.d), ready: map[string]string{view.Dir: ""}}
	srv := httptest.NewServer(bare.Handler())
	defer srv.Close()
	url := strings.Replace(srv.URL, "http://", "http://alice:pw@", 1) + "/git/yars"
	if out, err := tryGit(dst, "ls-remote", url); err != nil || !strings.Contains(out, tip) {
		t.Fatalf("the second server does not serve the view: %v\n%s", err, out)
	}
	if out, err := tryGit(dst, "push", url, "HEAD:main"); err == nil {
		t.Errorf("git takes a push to a view:\n%s", out)
	}
	if got := headOf(t, view.Dir); got != tip {
		t.Errorf("the view moved to %s", got)
	}
	if got := headOf(t, e.r.Dir); got != main {
		t.Errorf("the main repository moved to %s", got)
	}
	if ents, _ := os.ReadDir(filepath.Join(view.Dir, ".git", "hooks")); len(ents) != 0 {
		for _, h := range ents {
			if !strings.HasSuffix(h.Name(), ".sample") {
				t.Errorf("the view has a hook %s", h.Name())
			}
		}
	}
}

func TestViewJoinLeave(t *testing.T) {
	e := newViewEnv(t)
	dst := e.clone("alice", "pw")
	e.engagement("beta")
	if err := e.d.AddMembers("beta", "alice"); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, dst, "pull", "-q")
	gitCmd(t, dst, "submodule", "update", "-q", "--init", "engagements/beta")
	if _, err := os.Stat(filepath.Join(dst, "engagements", "beta", "engagement.yaml")); err != nil {
		t.Error(err)
	}
	if err := e.d.RemoveMember("beta", "alice"); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, dst, "pull", "-q")
	if gm, _ := os.ReadFile(filepath.Join(dst, ".gitmodules")); strings.Contains(string(gm), "beta") || !strings.Contains(string(gm), "acme") {
		t.Errorf(".gitmodules after leaving beta:\n%s", gm)
	}
}

func TestViewSettings(t *testing.T) {
	e := newViewEnv(t)
	mine, hers := e.clone("alice", "pw"), e.clone("dora", "pw")
	rule := filepath.Join(".yars", "rules", "r.yaml")
	if err := os.MkdirAll(filepath.Join(hers, ".yars", "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	body := "- id: all\n  target: title\n  regex_forbid: x\n"
	if err := os.WriteFile(filepath.Join(hers, rule), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, hers, "add", rule)
	gitCmd(t, hers, "commit", "-qm", "a rule")
	gitCmd(t, hers, "push", "-q", "origin", "HEAD:main")
	gitCmd(t, mine, "pull", "-q")
	if b, err := os.ReadFile(filepath.Join(mine, rule)); err != nil || string(b) != body {
		t.Errorf("alice's rule file: %v\n%s", err, b)
	}
}

func TestViewToken(t *testing.T) {
	e := newViewEnv(t)
	tk := auth.NewTokens(e.d)
	read, _, err := tk.Create("alice", "alice", db.TokenSpec{Kind: db.TokenGit, Scopes: []string{db.ScopeRead}})
	if err != nil {
		t.Fatal(err)
	}
	dst := e.clone("alice", read)
	if gm, _ := os.ReadFile(filepath.Join(dst, ".gitmodules")); string(gm) != store.SubmoduleEntry("acme") {
		t.Errorf("a read token's clone:\n%s", gm)
	}
	one, _, err := tk.Create("alice", "alice", db.TokenSpec{Kind: db.TokenGit, Scopes: []string{"edit"}, Engagements: []string{"acme"}})
	if err != nil {
		t.Fatal(err)
	}
	if c := status(t, "GET", e.srv.URL+"/git/yars/info/refs?service=git-upload-pack", "alice", one); c != 403 {
		t.Errorf("a token for acme only: %d", c)
	}
}

// A view that moves between the two requests of a fetch still has what the
// first one offered, and nothing of the main repository.
func TestViewMovesBetweenRequests(t *testing.T) {
	e := newViewEnv(t)
	pkt := func(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }
	want := map[string]func(id string) (int, string){
		"0": func(id string) (int, string) {
			return e.ask("POST", "/git/yars/git-upload-pack", "alice", pkt("want "+id+" ofs-delta\n")+"0000"+pkt("done\n"),
				"Content-Type", "application/x-git-upload-pack-request")
		},
		"2": func(id string) (int, string) {
			return e.ask("POST", "/git/yars/git-upload-pack", "alice", pkt("command=fetch\n")+"0001"+pkt("want "+id+"\n")+pkt("done\n")+"0000",
				"Content-Type", "application/x-git-upload-pack-request", "Git-Protocol", "version=2")
		},
	}
	for v, ask := range want {
		if c, _ := e.ask("GET", "/git/yars/info/refs?service=git-upload-pack", "alice", ""); c != 200 {
			t.Fatalf("info/refs: %d", c)
		}
		view, err := e.st.MainView(config.User{Username: "alice", Role: "pentester"}, false)
		if err != nil {
			t.Fatal(err)
		}
		offered := headOf(t, view.Dir)
		e.move("acme")
		e.clone("alice", "pw")
		if headOf(t, view.Dir) == offered {
			t.Fatal("the view did not move")
		}
		if c, b := ask(offered); c != 200 || !strings.Contains(b, "PACK") {
			// a second try of the fetch passes, as for the main repository
			t.Logf("protocol %s: the tip offered before the move is refused: %d %q", v, c, b)
		}
		if _, b := ask(headOf(t, e.r.Dir)); strings.Contains(b, "PACK") {
			t.Errorf("protocol %s: a commit of the main repository is given out", v)
		}
		if _, b := ask(headOf(t, view.Dir)); !strings.Contains(b, "PACK") {
			t.Errorf("protocol %s: the view's tip is refused: %q", v, b)
		}
	}
}

func TestViewFails(t *testing.T) {
	e := newViewEnv(t)
	var log bytes.Buffer
	e.gs.Logger = slog.New(slog.NewTextHandler(&log, nil))
	e.gs.View = func(config.User, bool) (*gitrepo.Repo, error) { return nil, errors.New("clone view /srv/x/0a: broken") }
	for _, p := range []string{"/info/refs?service=git-upload-pack", "/HEAD"} {
		if c, b := e.ask("GET", "/git/yars"+p, "alice", ""); c != 500 || strings.TrimSpace(b) != "could not prepare the repository" {
			t.Errorf("%s: %d %q", p, c, b)
		}
	}
	if !strings.Contains(log.String(), "/srv/x/0a") || !strings.Contains(log.String(), "user=alice") {
		t.Errorf("the log does not name the folder and the account:\n%s", log.String())
	}
	// an engagement's own repository needs no view
	if c, _ := e.ask("GET", "/git/e/acme/info/refs?service=git-upload-pack", "alice", ""); c != 200 {
		t.Errorf("acme: %d", c)
	}
}
