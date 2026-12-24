package gitserve

import (
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
)

// slowPost sends a git request whose body is held back until the server has let
// the request in and change is made: the answer's code and text.
func (e *lintEnv) slowPost(t *testing.T, path, pw, body string, change func() error) (int, string) {
	t.Helper()
	in := make(chan struct{}, 8)
	see := e.st.CanSee
	e.gs.CanSee = func(u config.User, eng string) bool {
		ok := see(u, eng)
		in <- struct{}{}
		return ok
	}
	pr, pw2 := io.Pipe()
	req, err := http.NewRequest("POST", e.srv.URL+path, pr)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("alice", pw)
	req.Header.Set("Content-Type", "application/x-"+path[strings.LastIndex(path, "/")+1:]+"-request")
	req.Header.Set("Git-Protocol", "version=2")
	go func() {
		io.WriteString(pw2, body[:4])
		<-in
		if err := change(); err != nil {
			t.Errorf("the change: %v", err)
		}
		io.WriteString(pw2, body[4:])
		pw2.Close()
	}()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// A request whose body arrives slowly is asked for its access again once the
// body is there: a login, a token or a place on the team that ended meanwhile
// gets what a new request would get.
func TestAccessAskedAgainAfterTheBody(t *testing.T) {
	const fetch, push = "/git/e/acme/git-upload-pack", "/git/e/acme/git-receive-pack"
	for name, c := range map[string]struct {
		path   string
		token  bool
		change func(e *lintEnv) error
		code   int
		want   string
	}{
		"nothing changed":         {fetch, false, func(*lintEnv) error { return nil }, 200, "refs/heads/main"},
		"nothing changed, token":  {fetch, true, func(*lintEnv) error { return nil }, 200, "refs/heads/main"},
		"a push, nothing changed": {push, false, func(*lintEnv) error { return nil }, 200, ""},
		"off the team":            {fetch, false, func(e *lintEnv) error { return e.d.RemoveMember("acme", "alice") }, 404, NoEngagement},
		"disabled":                {fetch, false, func(e *lintEnv) error { return e.d.SetDisabled("alice", true) }, 401, ""},
		"disabled, token":         {fetch, true, func(e *lintEnv) error { return e.d.SetDisabled("alice", true) }, 401, ""},
		"token revoked":           {fetch, true, func(e *lintEnv) error { return e.gs.Tokens.Revoke("alice", "alice") }, 401, ""},
		"password changed":        {fetch, false, func(e *lintEnv) error { return e.d.SetPassword("alice", testHash(t, "other")) }, 401, ""},
		"two-factor required":     {fetch, false, func(e *lintEnv) error { return e.d.SetSetting(db.RequireTwoFactorKey, "all") }, 403, auth.ErrSetUpTwoFactor.Error()},
		"a push, off the team":    {push, false, func(e *lintEnv) error { return e.d.RemoveMember("acme", "alice") }, 404, NoEngagement},
		"a push, disabled":        {push, false, func(e *lintEnv) error { return e.d.SetDisabled("alice", true) }, 401, ""},
	} {
		t.Run(name, func(t *testing.T) {
			e := setupLint(t)
			e.gs.NeedsTwoFactor = func(u config.User) bool {
				need, err := e.st.NeedsTwoFactor(u)
				return need || err != nil
			}
			pw, body := "pw", "0014command=ls-refs\n0000"
			if c.token {
				pw = e.tokR
			}
			if c.path == push {
				body = "0000" // no command: git answers nothing
			}
			code, got := e.slowPost(t, c.path, pw, body, func() error { return c.change(e) })
			if code != c.code || !strings.Contains(got, c.want) || (code != 200 && strings.Contains(got, "refs/heads")) {
				t.Errorf("%d %q, want %d %q", code, got, c.code, c.want)
			}
		})
	}
}

// A fetch of the main repository that began while its account saw every
// engagement is not answered from it once the account does not.
func TestMainRepositoryAskedAgainAfterTheBody(t *testing.T) {
	e := setupLint(t)
	var hidden atomic.Bool
	view, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	asked := make(chan struct{}, 8)
	e.gs.View = func(config.User, bool) (*gitrepo.Repo, error) {
		defer func() { asked <- struct{}{} }()
		if hidden.Load() {
			return view, nil
		}
		return nil, nil
	}
	pr, pw := io.Pipe()
	req, _ := http.NewRequest("POST", e.srv.URL+"/git/yars/git-upload-pack", pr)
	req.SetBasicAuth("alice", "pw")
	req.Header.Set("Content-Type", "application/x-git-upload-pack-request")
	req.Header.Set("Git-Protocol", "version=2")
	go func() {
		io.WriteString(pw, "0014")
		<-asked
		hidden.Store(true)
		io.WriteString(pw, "command=ls-refs\n0000")
		pw.Close()
	}()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, _ := io.ReadAll(resp.Body); resp.StatusCode != 403 || strings.Contains(string(b), "refs/heads") {
		t.Errorf("%d %q", resp.StatusCode, b)
	}
}
