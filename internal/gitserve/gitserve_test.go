package gitserve

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/testgit"
)

// acmeRefs is what a clone or a pull of the engagement acme asks for first.
const acmeRefs = "/git/e/acme/info/refs?service=git-upload-pack"

// setupDB is a git server with the engagement acme, whose team is alice; pen2 is
// on no team.
func setupDB(t *testing.T) (*httptest.Server, *gitrepo.Repo, *db.DB) {
	t.Helper()
	return setupServer(t, nil)
}

// setupServer is setupDB with a change to the git server before it starts.
func setupServer(t *testing.T, change func(*Server)) (*httptest.Server, *gitrepo.Repo, *db.DB) {
	t.Helper()
	r, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(filepath.Join(t.TempDir(), "yars.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	st := store.New(r, config.Default(), d)
	if err := st.CreateEngagement(store.Engagement{ID: "acme", Name: "ACME"}, gitrepo.Author{Name: "a", Email: "a@a"}); err != nil {
		t.Fatal(err)
	}
	hash := testHash(t, "pw")
	d.AddUser(config.User{Username: "alice", Role: "pentester", PasswordHash: hash})
	d.AddUser(config.User{Username: "pen2", Role: "pentester", PasswordHash: hash})
	d.AddMembers("acme", "alice")
	gs := &Server{Repo: r, Auth: auth.New(d), Tokens: auth.NewTokens(d), CanSee: st.CanSee}
	if change != nil {
		change(gs)
	}
	mux := http.NewServeMux()
	mux.Handle("/git/", gs.Handler())
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, r, d
}

// Failed git logins count toward the lockout as the website's do: after five,
// even the right password is refused for a while.
func TestGitLoginLockout(t *testing.T) {
	srv, _, _ := setupDB(t)
	for range 5 {
		if c := status(t, "GET", srv.URL+acmeRefs, "alice", "wrong"); c != 401 {
			t.Fatalf("a wrong password: %d", c)
		}
	}
	if c := status(t, "GET", srv.URL+acmeRefs, "alice", "pw"); c != 401 {
		t.Fatalf("the right password after five failures: %d", c)
	}
}

// A long name is refused as an unknown one is, and what is stored of it stays
// short.
func TestGitLoginLongName(t *testing.T) {
	srv, _, d := setupDB(t)
	name := strings.Repeat("a", 100<<10)
	for range db.LoginTries {
		if c := status(t, "GET", srv.URL+acmeRefs, name, "x"); c != 401 {
			t.Fatalf("%d", c)
		}
	}
	if _, locked, err := d.LockedUntil(name); err != nil || !locked {
		t.Errorf("not locked out, %v", err)
	}
	var stored int
	if err := d.QueryRow("SELECT max(length(username)) FROM login_attempts").Scan(&stored); err != nil || stored > 100 {
		t.Errorf("%d letters are stored, %v", stored, err)
	}
	if l, err := d.AuditLog(10); err != nil || len(l) != 1 || l[0].Action != db.LoginLocked || l[0].Target != config.CutName(name) {
		t.Errorf("audit %+v, %v", l, err)
	}
}

// Many first requests of one login at once (a clone) all get through: the
// same credentials are checked once while that check runs, instead of each
// counting as a login attempt in flight, past the lockout's limit refused.
// Wrong passwords at once still count one attempt each: they lock the name
// out, and even the right password is refused after them.
func TestParallelFirstLogins(t *testing.T) {
	srv, _, d := setupDB(t)
	// a hash slow enough that the checks overlap
	h, err := bcrypt.GenerateFromPassword([]byte("pw"), 10)
	if err != nil {
		t.Fatal(err)
	}
	d.AddUser(config.User{Username: "carl", Role: "pentester", PasswordHash: string(h)})
	d.AddUser(config.User{Username: "dave", Role: "pentester", PasswordHash: string(h)})
	d.AddMembers("acme", "carl", "dave")
	get := func(user, pw string) int {
		req, _ := http.NewRequest("GET", srv.URL+acmeRefs, nil)
		req.SetBasicAuth(user, pw)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	atOnce := func(user, pw string) []int {
		var wg sync.WaitGroup
		codes := make([]int, 24)
		for i := range codes {
			wg.Add(1)
			go func() {
				defer wg.Done()
				codes[i] = get(user, pw)
			}()
		}
		wg.Wait()
		return codes
	}
	codes := atOnce("carl", "pw")
	for _, c := range codes {
		if c != 200 {
			t.Fatalf("parallel first logins with the right password: %v", codes)
		}
	}
	for _, c := range atOnce("dave", "wrong") {
		if c != 401 {
			t.Fatalf("a wrong password: %d", c)
		}
	}
	if c := get("dave", "pw"); c != 401 {
		t.Fatalf("the right password after wrong ones at once: %d", c)
	}
}

// The credential cache must not outlive the account: a deleted user or a
// changed password stops working at once.
func TestCacheFollowsAccountChanges(t *testing.T) {
	srv, _, d := setupDB(t)
	get := func(pw string) int {
		t.Helper()
		return status(t, "GET", srv.URL+acmeRefs, "alice", pw)
	}
	if c := get("pw"); c != 200 {
		t.Fatalf("login %d", c)
	}
	h := testHash(t, "new")
	d.SetPassword("alice", h)
	if c := get("pw"); c != 401 {
		t.Fatalf("old password still works from the cache: %d", c)
	}
	if c := get("new"); c != 200 {
		t.Fatalf("new password %d", c)
	}
	d.DeleteUser("alice")
	if c := get("new"); c != 401 {
		t.Fatalf("deleted account still works from the cache: %d", c)
	}
}

// Expired logins leave the credential cache on the next miss: it does not
// grow with every password ever used.
func TestCredCachePurged(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "yars.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	d.AddUser(config.User{Username: "alice", Role: "pentester", PasswordHash: testHash(t, "pw")})
	s := &Server{Auth: auth.New(d)}
	s.cache = map[string]cached{
		"old":   {config.User{Username: "x"}, time.Now().Add(-time.Minute)},
		"fresh": {config.User{Username: "y"}, time.Now().Add(time.Minute)},
	}
	s.check("alice", "wrong")
	if _, ok := s.cache["old"]; ok {
		t.Fatal("an expired login is still cached")
	}
	if _, ok := s.cache["fresh"]; !ok {
		t.Fatal("a valid login was purged")
	}
}

func gitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	return testgit.As(t, dir, "alice", args...)
}

// gitTry is gitCmd for a command that may fail; it returns what git said.
func gitTry(dir string, args ...string) (string, error) {
	return testgit.TryAs(dir, "alice", args...)
}

func TestAuthRequired(t *testing.T) {
	srv, _, _ := setupDB(t)
	get := func(path, user, pw string) int {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		if user != "" {
			req.SetBasicAuth(user, pw)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == 401 && resp.Header.Get("WWW-Authenticate") == "" {
			t.Error("401 without WWW-Authenticate")
		}
		return resp.StatusCode
	}
	if c := get(acmeRefs, "", ""); c != 401 {
		t.Errorf("no auth: %d", c)
	}
	if c := get(acmeRefs, "alice", "nope"); c != 401 {
		t.Errorf("bad password: %d", c)
	}
	if c := get(acmeRefs, "alice", "pw"); c != 200 {
		t.Errorf("good auth: %d", c)
	}
	for _, p := range []string{"/git/other", "/git/yarsx", "/git/e/nope", "/git/e/..", "/git/e/.git", "/git/e/-x"} {
		if c := get(p+"/info/refs?service=git-upload-pack", "alice", "pw"); c != 404 {
			t.Errorf("%s: %d", p, c)
		}
	}
	// without a login nothing tells which engagements exist
	for _, p := range []string{"/git/e/nope", "/git/yars"} {
		if c := get(p+"/info/refs?service=git-upload-pack", "", ""); c != 401 {
			t.Errorf("%s without auth: %d", p, c)
		}
	}
	// nor is an engagement reached through its folder in the main repository
	if c := get("/git/yars/engagements/acme/HEAD", "alice", "pw"); c != 404 {
		t.Errorf("an engagement below the main repository: %d", c)
	}
}

// cloneOf clones path of the server as user into a new folder.
func cloneOf(t *testing.T, srv *httptest.Server, user, path string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "clone")
	gitCmd(t, t.TempDir(), "clone", "-q", strings.Replace(srv.URL, "http://", "http://"+user+":pw@", 1)+path, dst)
	return dst
}

// A clone has the engagement's files and its commits, none of another's or of
// the main repository, and a pull brings what the store wrote since.
func TestCloneAndPull(t *testing.T) {
	srv, r, d := setupDB(t)
	dst := cloneOf(t, srv, "alice", "/git/e/acme")
	if _, err := os.Stat(filepath.Join(dst, "engagement.yaml")); err != nil {
		t.Fatalf("the clone lacks the engagement: %v", err)
	}
	st := store.New(r, config.Default(), d)
	if _, err := st.CreateFinding("acme", "SQL injection", gitrepo.Author{Name: "alice", Email: "a@a"}); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, dst, "pull", "-q")
	if got, _ := filepath.Glob(filepath.Join(dst, "findings", "F-001-*", "finding.md")); len(got) != 1 {
		t.Errorf("the pull brought %v", got)
	}
	if log := gitCmd(t, dst, "log", "--format=%s"); log != "F-001: create\nengagement acme: create" {
		t.Errorf("history:\n%s", log)
	}
}

// Over git a deleted engagement is one that never was, and a pull of its clone
// makes no folder again.
func TestDeletedEngagementOverGit(t *testing.T) {
	srv, r, d := setupDB(t)
	dora := config.User{Username: "dora", Role: "director", PasswordHash: testHash(t, "pw")}
	if err := d.AddUser(dora); err != nil {
		t.Fatal(err)
	}
	own := cloneOf(t, srv, "alice", "/git/e/acme")
	st := store.New(r, config.Default(), d)
	if err := st.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	m, err := st.EngMeta("acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteEngagement("acme", m.ArchivedAt, func() (config.User, error) { return dora, nil }); err != nil {
		t.Fatal(err)
	}
	if out, err := gitTry(own, "pull", "-q"); err == nil || !strings.Contains(out, "not found") {
		t.Errorf("the pull: %v\n%s", err, out)
	}
	if _, err := os.Lstat(filepath.Join(r.Dir, "engagements", "acme")); !os.IsNotExist(err) {
		t.Errorf("the folder is there again: %v", err)
	}
}

// Every ID an engagement can be made with is served and cleaned at the start:
// git has no rule of its own for them.
func TestEveryEngagementIDOverGit(t *testing.T) {
	srv, r, d := setupDB(t)
	dora := config.User{Username: "dora", Role: "director", PasswordHash: testHash(t, "pw")}
	if err := d.AddUser(dora); err != nil {
		t.Fatal(err)
	}
	st := store.New(r, config.Default(), d)
	for _, id := range []string{"_acme", "-acme", "a..b"} {
		if _, err := st.NewEngagement(store.Engagement{ID: id, Name: "X"}, nil, dora); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		dst := cloneOf(t, srv, "dora", "/git/e/"+id)
		if _, err := os.Stat(filepath.Join(dst, "engagement.yaml")); err != nil {
			t.Errorf("%s: the clone lacks the engagement: %v", id, err)
		}
		dir := filepath.Join(r.Dir, "engagements", id)
		left := filepath.Join(dir, "findings", "F-009-left")
		if err := os.MkdirAll(left, 0o755); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(left, "finding.md"), []byte("x\n"), 0o644)
		if _, err := CleanLeftovers(r); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(left); !os.IsNotExist(err) {
			t.Errorf("%s: what a stop left stays: %v", id, err)
		}
	}
	gs := &Server{Repo: r}
	for _, id := range []string{"", ".", "..", ".git", store.DeletedPrefix + "acme", "a/b"} {
		if _, ok := gs.engRepo(id); ok {
			t.Errorf("%q is served", id)
		}
	}
}
