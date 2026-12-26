package gitserve

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// lsRefs is the body of a git request for the branches, in git's protocol 2.
const lsRefs = "0014command=ls-refs\n0000"

// slowFetch asks for the branches of acme with a body that is held back until the
// server has let the request in and change is made: the answer's code and text.
func (e *gitEnv) slowFetch(t *testing.T, pw string, change func() error) (int, string) {
	t.Helper()
	in := make(chan struct{}, 8)
	see := e.st.CanSee
	e.gs.CanSee = func(u config.User, eng string) bool {
		ok := see(u, eng)
		in <- struct{}{}
		return ok
	}
	pr, pw2 := io.Pipe()
	req, err := http.NewRequest("POST", e.srv.URL+"/git/e/acme/git-upload-pack", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("alice", pw)
	req.Header.Set("Content-Type", "application/x-git-upload-pack-request")
	req.Header.Set("Git-Protocol", "version=2")
	go func() {
		io.WriteString(pw2, lsRefs[:4])
		<-in
		if err := change(); err != nil {
			t.Errorf("the change: %v", err)
		}
		io.WriteString(pw2, lsRefs[4:])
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
	for name, c := range map[string]struct {
		token  bool
		change func(e *gitEnv) error
		code   int
		want   string
	}{
		"nothing changed":        {false, func(*gitEnv) error { return nil }, 200, "refs/heads/main"},
		"nothing changed, token": {true, func(*gitEnv) error { return nil }, 200, "refs/heads/main"},
		"off the team":           {false, func(e *gitEnv) error { return e.d.RemoveMember("acme", "alice") }, 404, notThere},
		"disabled":               {false, func(e *gitEnv) error { return e.d.SetDisabled("alice", true) }, 401, ""},
		"disabled, token":        {true, func(e *gitEnv) error { return e.d.SetDisabled("alice", true) }, 401, ""},
		"token revoked":          {true, func(e *gitEnv) error { return e.gs.Tokens.Revoke("alice", "alice") }, 401, ""},
		"password changed":       {false, func(e *gitEnv) error { return e.d.SetPassword("alice", testHash(t, "other")) }, 401, ""},
		"two-factor required":    {false, func(e *gitEnv) error { return e.d.SetSetting(db.RequireTwoFactorKey, "all") }, 403, auth.ErrSetUpTwoFactor.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			e := setupEnv(t)
			e.gs.NeedsTwoFactor = func(u config.User) bool {
				need, err := e.st.NeedsTwoFactor(u)
				return need || err != nil
			}
			pw := "pw"
			if c.token {
				pw = e.tokR
			}
			code, got := e.slowFetch(t, pw, func() error { return c.change(e) })
			if code != c.code || !strings.Contains(got, c.want) || (code != 200 && strings.Contains(got, "refs/heads")) {
				t.Errorf("%d %q, want %d %q", code, got, c.code, c.want)
			}
		})
	}
}
