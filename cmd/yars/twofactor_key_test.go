package main

import (
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/secret"
)

// A damaged .yars/secret.key shuts out no admin who has to set up two-factor
// login: a running server has read the key at its start and the Set up page
// works, and no server starts with a damaged one, whatever is required.
// Without the file the next start makes a new key.
func TestDamagedKeyWhileTwoFactorRequired(t *testing.T) {
	const pw = "password-1"
	s := serveLogged(t, nil, "yars", pw)
	if err := s.d.SetSetting(db.RequireTwoFactorKey, "all"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret.KeyPath(s.dir), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Jar: jar}
	resp, err := c.PostForm(s.url+"/login", url.Values{"username": {"dora"}, "password": {pw}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Request.URL.Path != "/settings/two-factor" {
		t.Errorf("the running server: %d %s", resp.StatusCode, resp.Request.URL.Path)
	}

	r, err := gitrepo.Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := startConfig(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := serverParts(r, cfg, s.d, s.st, nil, "yars", false, ""); err == nil || !strings.Contains(err.Error(), "secret key: "+secret.KeyPath(s.dir)) {
		t.Fatalf("a start with the damaged key: %v", err)
	}
	if err := os.Remove(secret.KeyPath(s.dir)); err != nil {
		t.Fatal(err)
	}
	srv, err := serverParts(r, cfg, s.d, s.st, nil, "yars", false, "")
	if err != nil {
		t.Fatalf("a start without the file: %v", err)
	}
	defer srv.Close()
	if _, err := srv.Secret.Encrypt("x"); err != nil {
		t.Error(err)
	}
	if _, ok := auth.New(s.d).Login("dora", pw); !ok {
		t.Error("the password does not log in")
	}
}
