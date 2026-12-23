package gitserve

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/secret"
	"github.com/abno525/yars/internal/store"
)

// A password of an account that has to set two-factor login up first is
// refused with that, for a clone, lint and reserve. The answer is asked for
// each request: a login git has already ends when an admin switches it on. A
// Git token goes on working.
func TestGitPasswordTwoFactorRequired(t *testing.T) {
	e := setupReserve(t)
	e.gs.NeedsTwoFactor = func(u config.User) bool {
		need, err := e.st.NeedsTwoFactor(u)
		return need || err != nil
	}
	fetch := e.srv.URL + "/git/e/acme/info/refs?service=git-upload-pack"
	if c, body := statusBody(t, fetch, "alice", "pw"); c != 200 {
		t.Fatalf("before: %d %q", c, body)
	}
	const want = "set up two-factor login first (log in on the website)"
	rule := func(v string) {
		t.Helper()
		if err := e.d.SetSetting(db.RequireTwoFactorKey, v); err != nil {
			t.Fatal(err)
		}
	}
	rule(store.FactorAll)
	for _, u := range []string{fetch, e.srv.URL + "/git/yars/info/refs?service=git-upload-pack", e.srv.URL + "/git/e/none/info/refs?service=git-upload-pack"} {
		if c, body := statusBody(t, u, "alice", "pw"); c != 403 || !strings.Contains(body, want) {
			t.Errorf("%s with the password: %d %q", u, c, body)
		}
	}
	n := e.rows(t)
	if resp, body, _ := e.reserve(t, "POST", "acme", "", "alice", "pw", ""); resp.StatusCode != 403 || !strings.Contains(body, want) || e.rows(t) != n {
		t.Errorf("reserve: %d %q, %d numbers taken", resp.StatusCode, body, e.rows(t)-n)
	}
	if resp, body := e.post(t, "POST", "acme", "alice", "pw", e.raw); resp.StatusCode != 403 || !strings.Contains(body, want) {
		t.Errorf("lint: %d %q", resp.StatusCode, body)
	}
	if c, body := statusBody(t, fetch, "alice", "wrong"); c != 401 || strings.Contains(body, "two-factor") {
		t.Errorf("a wrong password: %d %q", c, body)
	}
	if c, body := statusBody(t, fetch, "alice", e.tokR); c != 200 {
		t.Errorf("a Git token: %d %q", c, body)
	}
	// alice is no admin
	rule(store.FactorAdmins)
	if c, body := statusBody(t, fetch, "alice", "pw"); c != 200 {
		t.Errorf("required of others: %d %q", c, body)
	}
}

// Git cannot ask for a code: an account with a second factor uses a Git token
// as the password, and its own password is answered with that. A login git
// had before the second factor was on ends with it.
func TestGitPasswordWithTwoFactor(t *testing.T) {
	e := setupReserve(t)
	box, err := secret.New([]byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	e.gs.Auth.Box = func() (*secret.Box, error) { return box, nil }
	clone := func(pw string) (string, error) {
		url := strings.Replace(e.srv.URL, "http://", "http://alice:"+pw+"@", 1) + "/git/e/acme"
		cmd := exec.Command("git", "clone", "-q", url, filepath.Join(t.TempDir(), "c"))
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := clone("pw"); err != nil {
		t.Fatalf("before: %v %s", err, out)
	}
	sec, err := auth.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	u, _ := e.gs.Auth.Lookup("alice")
	if _, err := e.gs.Auth.TurnOn(u, sec, 0, ""); err != nil {
		t.Fatal(err)
	}
	const want = "two-factor login is on: use a Git token as the password (Settings › Tokens)"
	fetch := e.srv.URL + "/git/e/acme/info/refs?service=git-upload-pack"
	// more often than the lockout allows wrong ones: the password is right
	for range 2 * db.LoginTries {
		if c, body := statusBody(t, fetch, "alice", "pw"); c != 403 || !strings.Contains(body, want) {
			t.Fatalf("the password: %d %q", c, body)
		}
	}
	if out, err := clone("pw"); err == nil || !strings.Contains(out, "two-factor login is on") {
		t.Errorf("a clone with the password: %v %s", err, out)
	}
	if out, err := clone(e.tokR); err != nil {
		t.Errorf("a clone with a Git token: %v %s", err, out)
	}
	n := e.rows(t)
	if resp, body, _ := e.reserve(t, "POST", "acme", "", "alice", "pw", ""); resp.StatusCode != 403 || !strings.Contains(body, want) || e.rows(t) != n {
		t.Errorf("reserve with the password: %d %q, %d numbers taken", resp.StatusCode, body, e.rows(t)-n)
	}
	if c, body := statusBody(t, fetch, "alice", "wrong"); c != 401 || strings.Contains(body, "two-factor") {
		t.Errorf("a wrong password: %d %q", c, body)
	}
	if _, locked := e.gs.Auth.LockedUntil("alice"); locked {
		t.Error("the right password locked the account")
	}
}
