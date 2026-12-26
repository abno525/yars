package gitserve

import (
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

func status(t *testing.T, method, url, user, pw string) int {
	t.Helper()
	req, _ := http.NewRequest(method, url, nil)
	req.SetBasicAuth(user, pw)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// Engagement repos are for the engagement's team (and directors, admins).
func TestNonMemberNotFound(t *testing.T) {
	srv, _, d := setupDB(t)
	refs := srv.URL + acmeRefs
	if c := status(t, "GET", refs, "pen2", "pw"); c != 404 {
		t.Fatalf("non-member: %d", c)
	}
	if c := status(t, "GET", refs, "alice", "pw"); c != 200 {
		t.Fatalf("member: %d", c)
	}
	d.SetDisabled("alice", true)
	if c := status(t, "GET", refs, "alice", "pw"); c != 401 {
		t.Fatalf("disabled account: %d", c)
	}
}

// An engagement of others answers exactly as one that does not exist: a
// login cannot find out which engagements there are.
func TestForeignEngagementIsNotFound(t *testing.T) {
	srv, _, _ := setupServer(t, nil)
	type answer struct {
		code        int
		ctype, body string
	}
	ask := func(method, eng, rest string) answer {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+"/git/e/"+eng+rest, nil)
		req.SetBasicAuth("pen2", "pw")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return answer{resp.StatusCode, resp.Header.Get("Content-Type"), string(b)}
	}
	for _, c := range []struct{ method, rest string }{
		{"GET", "/info/refs?service=git-upload-pack"},
		{"GET", "/info/refs?service=git-receive-pack"},
		{"POST", "/git-receive-pack"},
		{"GET", "/HEAD"},
	} {
		theirs, none := ask(c.method, "acme", c.rest), ask(c.method, "nosuch", c.rest)
		if theirs != none || theirs.code != 404 || !strings.Contains(theirs.body, notThere) {
			t.Errorf("%s %s: %+v, one that does not exist: %+v", c.method, c.rest, theirs, none)
		}
	}
}

// A Git token is a password for its own account, whatever its actions, and one
// for some engagements reaches those only.
func TestGitTokens(t *testing.T) {
	srv, r, d := setupDB(t)
	if err := store.New(r, config.Default(), d).CreateEngagement(store.Engagement{ID: "beta", Name: "Beta"}, gitrepo.Author{Name: "a", Email: "a@a"}); err != nil {
		t.Fatal(err)
	}
	if err := d.AddMembers("beta", "alice"); err != nil {
		t.Fatal(err)
	}
	tk := auth.NewTokens(d)
	token := func(s db.TokenSpec) string {
		t.Helper()
		pw, _, err := tk.Create("alice", "alice", s)
		if err != nil {
			t.Fatal(err)
		}
		return pw
	}
	read := token(db.TokenSpec{Kind: db.TokenGit, Scopes: []string{db.ScopeRead}})
	one := token(db.TokenSpec{Kind: db.TokenGit, Scopes: []string{"edit"}, Engagements: []string{"acme"}})
	mcp := token(db.TokenSpec{Kind: db.TokenMCP, Scopes: []string{db.ScopeAll}})
	beta := "/git/e/beta/info/refs?service=git-upload-pack"
	for _, c := range []struct {
		name, path, user, pw string
		code                 int
	}{
		{"a token to read", acmeRefs, "alice", read, 200},
		{"the same in another engagement", beta, "alice", read, 200},
		{"a token for one engagement", acmeRefs, "alice", one, 200},
		{"the same in another engagement", beta, "alice", one, 403},
		{"a token under another name", acmeRefs, "pen2", read, 401},
		{"an MCP token", acmeRefs, "alice", mcp, 401},
	} {
		if got := status(t, "GET", srv.URL+c.path, c.user, c.pw); got != c.code {
			t.Errorf("%s: %d, want %d", c.name, got, c.code)
		}
	}
	gitCmd(t, t.TempDir(), "clone", "-q", strings.Replace(srv.URL, "http://", "http://alice:"+read+"@", 1)+"/git/e/acme", filepath.Join(t.TempDir(), "clone"))
}
