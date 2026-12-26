package gitserve

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/testgit"
)

// Nobody pushes, with a password or with any token, to an engagement or to
// the main repository, and nobody clones the main one. The answer says where to
// work instead, and comes before a byte of a push is read.
func TestPushRefused(t *testing.T) {
	srv, r, d := setupDB(t)
	d.AddUser(config.User{Username: "dora", Role: "director", IsAdmin: true, PasswordHash: testHash(t, "pw")})
	tk := auth.NewTokens(d)
	logins := map[string][2]string{"a member": {"alice", "pw"}, "a director and admin": {"dora", "pw"}}
	for name, scopes := range map[string][]string{"read": {db.ScopeRead}, "edit": {"edit"}, "create": {"create"}, "every action": {db.ScopeAll}} {
		pw, _, err := tk.Create("dora", "dora", db.TokenSpec{Kind: db.TokenGit, Scopes: scopes})
		if err != nil {
			t.Fatal(err)
		}
		logins["a token: "+name] = [2]string{"dora", pw}
	}
	ask := func(method, path string, login [2]string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, nil)
		req.SetBasicAuth(login[0], login[1])
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, strings.TrimSpace(string(b))
	}
	for _, repo := range []string{"/git/e/acme", "/git/yars"} {
		for name, login := range logins {
			if resp, body := ask("GET", repo+"/info/refs?service=git-receive-pack", login); resp.StatusCode != 403 || body != NoPush {
				t.Errorf("%s, %s: a push begins: %d %q", repo, name, resp.StatusCode, body)
			}
			if resp, body := ask("POST", repo+"/git-receive-pack", login); resp.StatusCode != 403 || body != NoPush {
				t.Errorf("%s, %s: a push: %d %q", repo, name, resp.StatusCode, body)
			}
			resp, body := ask("GET", repo+"/info/refs?service=git-upload-pack", login)
			if repo == "/git/yars" && (resp.StatusCode != 404 || body != NoMain) || repo != "/git/yars" && resp.StatusCode != 200 {
				t.Errorf("%s, %s: a fetch: %d %q", repo, name, resp.StatusCode, body)
			}
		}
		// git takes the last of two parameters: it still offers no push
		for _, q := range []string{"service=git-upload-pack&service=git-receive-pack", "service=git-receive-pack&service=git-upload-pack"} {
			if resp, body := ask("GET", repo+"/info/refs?"+q, logins["a member"]); resp.StatusCode != 403 || body != NoPush {
				t.Errorf("%s?%s: %d %q", repo, q, resp.StatusCode, body)
			}
		}
		if got := rawPost(t, srv.URL, repo+"/git-receive-pack", 1<<30, "0094"); !strings.HasPrefix(got, "HTTP/1.1 403 ") || !strings.Contains(got, NoPush) {
			t.Errorf("%s: the head of a large push got %q", repo, got)
		}
		if resp, body := ask("POST", repo+"/git-receive-pack", [2]string{"alice", "wrong"}); resp.StatusCode != 401 || strings.Contains(body, NoPush) {
			t.Errorf("%s: a push with a wrong password: %d %q", repo, resp.StatusCode, body)
		}
	}

	// git shows the sentence to whoever pushes, and to whoever clones all
	dst := cloneOf(t, srv, "alice", "/git/e/acme")
	if err := os.WriteFile(filepath.Join(dst, "notes.txt"), []byte("hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, dst, "add", "-A")
	gitCmd(t, dst, "commit", "-qm", "note")
	head := testgit.Run(t, filepath.Join(r.Dir, "engagements", "acme"), "rev-parse", "HEAD")
	if out, err := gitTry(dst, "push", "origin", "HEAD"); err == nil || !strings.Contains(out, NoPush) {
		t.Errorf("git push: %v %s", err, out)
	}
	if now := testgit.Run(t, filepath.Join(r.Dir, "engagements", "acme"), "rev-parse", "HEAD"); now != head {
		t.Errorf("a refused push moved the branch from %s to %s", head, now)
	}
	if out, err := gitTry(t.TempDir(), "clone", strings.Replace(srv.URL, "http://", "http://dora:pw@", 1)+"/git/yars", "all"); err == nil || !strings.Contains(out, NoMain) {
		t.Errorf("git clone of everything: %v %s", err, out)
	}
}

// A data folder of a server that took pushes has a hook in each repository,
// which names a command that is gone, settings that let git take a push, and
// the views of the main repository that accounts cloned. The start takes them
// away, and leaves a hook that is not YARS's and what is no view.
func TestDropOldSetup(t *testing.T) {
	_, r, _ := setupDB(t)
	eng := filepath.Join(r.Dir, "engagements", "acme")
	old := map[string]string{"http.receivepack": "true", "receive.denyCurrentBranch": "updateInstead", "receive.denyNonFastForwards": "true",
		"receive.denyDeletes": "true", "receive.fsckObjects": "true"}
	hookOf := func(dir string) string { return filepath.Join(dir, ".git", "hooks", "pre-receive") }
	write := func(dir, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(hookOf(dir)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(hookOf(dir), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
		for k, v := range old {
			testgit.Run(t, dir, "config", k, v)
		}
		testgit.Run(t, dir, "config", "core.hooksPath", filepath.Dir(hookOf(dir)))
	}
	views := filepath.Join(r.Dir, ".yars", "views")
	put(t, filepath.Join(views, strings.Repeat("0a", 16), ".git", "HEAD"), "ref: refs/heads/main\n")
	write(r.Dir, "#!/bin/sh\nexec '/usr/bin/yars' hook pre-receive --data '/srv/yars'\n")
	write(eng, "#!/bin/sh\nexec '/usr/bin/yars' hook pre-receive --data '/srv/yars' --eng acme\n")
	for range 2 { // the second start finds nothing
		if err := DropOldSetup(r); err != nil {
			t.Fatal(err)
		}
		for _, dir := range []string{r.Dir, eng} {
			if _, err := os.Stat(hookOf(dir)); !os.IsNotExist(err) {
				t.Errorf("%s: the hook is there: %v", dir, err)
			}
			for k := range old {
				if v, _ := testgit.Try(dir, "config", "--local", k); v != "" {
					t.Errorf("%s: %s is %q", dir, k, v)
				}
			}
			if v, _ := testgit.Try(dir, "config", "--local", "core.hooksPath"); v != "" {
				t.Errorf("%s: core.hooksPath is %q", dir, v)
			}
		}
		if _, err := os.Stat(views); !os.IsNotExist(err) {
			t.Errorf("the views are there: %v", err)
		}
	}
	const own = "#!/bin/sh\nexit 0\n"
	write(eng, own)
	note := filepath.Join(views, "notes", "a.md")
	put(t, note, "x")
	if err := DropOldSetup(r); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(note); err != nil {
		t.Errorf("a file that is no view's: %v", err)
	}
	if b, err := os.ReadFile(hookOf(eng)); err != nil || string(b) != own {
		t.Errorf("somebody's own hook: %q %v", b, err)
	}
}
