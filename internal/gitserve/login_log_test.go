package gitserve

import (
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/logs"
)

// A wrong password over git is a failed login in the service log, with the
// name and the address; a request without credentials (git's first) and a
// good password write nothing, and the password is never logged.
func TestFailedGitPasswordReachesTheServiceLog(t *testing.T) {
	lg, out := logs.NewRecorder()
	srv, _, _ := setupServer(t, func(gs *Server) { gs.Logger, gs.Auth.Logger = lg, lg })
	get := func(user, pw string) int {
		t.Helper()
		req, _ := http.NewRequest("GET", srv.URL+"/git/e/acme/info/refs?service=git-upload-pack", nil)
		if user != "" {
			req.SetBasicAuth(user, pw)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if code := get("", ""); code != http.StatusUnauthorized || len(out.Records()) != 0 {
		t.Fatalf("no credentials: %d, log %q", code, out.Text())
	}
	if code := get("alice", "pw"); code != http.StatusOK || len(out.Records()) != 0 {
		t.Fatalf("a good password: %d, log %q", code, out.Text())
	}
	if code := get("alice", "wrong-secret"); code != http.StatusUnauthorized {
		t.Fatalf("a wrong password: %d", code)
	}
	recs := out.Records()
	if len(recs) != 1 || recs[0].Msg != "git login failed" || recs[0].Str("user") != "alice" || recs[0].Level < slog.LevelInfo ||
		!strings.HasPrefix(recs[0].Str("remote"), "127.0.0.1:") || strings.Contains(out.Text(), "wrong-secret") {
		t.Fatalf("log %q", out.Text())
	}
}

// A login that cannot be looked up is the server's failure, for a password, a
// password git has already and a token alike: the answer asks for no other one,
// and the cause is in the service log.
func TestGitLoginOnFailingDatabase(t *testing.T) {
	const path = "/git/e/acme/info/refs?service=git-upload-pack"
	for name, c := range map[string]struct {
		token, before bool
		gone          string // the table
	}{
		"password":         {false, false, "users"},
		"password, cached": {false, true, "users"},
		"password, a rule": {false, true, "server_settings"},
		"token":            {true, false, "tokens"},
		"token's account":  {true, false, "users"},
	} {
		t.Run(name, func(t *testing.T) {
			e := setupEnv(t)
			lg, out := logs.NewRecorder()
			e.gs.Logger, e.gs.Auth.Logger, e.gs.NeedsTwoFactor = lg, lg, e.st.NeedsTwoFactor
			pw := "pw"
			if c.token {
				pw = e.tokR
			}
			if c.before {
				if code, body := statusBody(t, e.srv.URL+path, "alice", pw); code != 200 {
					t.Fatalf("before: %d %q", code, body)
				}
			}
			if _, err := e.d.Exec("ALTER TABLE " + c.gone + " RENAME TO gone"); err != nil {
				t.Fatal(err)
			}
			if code, body := statusBody(t, e.srv.URL+path, "alice", pw); code != http.StatusInternalServerError || body != "internal error\n" {
				t.Errorf("%d %q", code, body)
			}
			if l := out.With("git: a login is not checked"); len(l) != 1 || !strings.Contains(l[0].Str("err"), "no such table") || strings.Contains(out.Text(), "login failed") {
				t.Errorf("log:\n%s", out.Text())
			}
		})
	}
	// so it is when the login is asked again after a request's body
	for name, token := range map[string]bool{"password": false, "token": true} {
		e := setupEnv(t)
		pw := "pw"
		if token {
			pw = e.tokR
		}
		if code, body := e.slowFetch(t, pw, func() error { _, err := e.d.Exec("ALTER TABLE users RENAME TO gone"); return err }); code != http.StatusInternalServerError {
			t.Errorf("%s, after the body: %d %q", name, code, body)
		}
	}
}

// What git http-backend writes to stderr is a line of the service log each,
// with the engagement and the account, never free text on the process's own
// stderr.
func TestGitBackendStderrIsLogged(t *testing.T) {
	lg, out := logs.NewRecorder()
	w := logs.NewLineWriter(lg, slog.LevelWarn, "git http-backend", slog.String("eng", "acme"), slog.String("user", "alice"))
	w.Write([]byte("fatal: bad ob"))
	w.Write([]byte("ject\nerror: second\nlast"))
	w.Flush()
	recs := out.With("git http-backend")
	if len(recs) != 3 || recs[0].Str("err") != "fatal: bad object" || recs[1].Str("err") != "error: second" || recs[2].Str("err") != "last" ||
		recs[0].Str("eng") != "acme" || recs[0].Str("user") != "alice" || recs[0].Level != slog.LevelWarn {
		t.Fatalf("log:\n%s", out.Text())
	}
}
