package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/gitserve"
	"github.com/abno525/yars/internal/store"
)

// cloneAs clones the main repository as user, with the command the pages
// show (the login in the URL).
func cloneAs(t *testing.T, p *pushEnv, user string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "yars")
	for _, args := range [][]string{
		{"clone", "-q", "--recurse-submodules", withLogin(t, p.url, user, "pw") + "/git/yars", dst},
		{"-C", dst, "submodule", "foreach", "-q", "git", "switch", "-q", "main"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: git %v: %v\n%s", user, args, err, out)
		}
	}
	return dst
}

// yars lint works on a clone that holds the account's own engagements only as
// it does on a director's clone.
func TestLintOnViewClone(t *testing.T) {
	var gs *gitserve.Server
	p := newPushEnvWith(t, func(s *gitserve.Server) { gs = s })
	gs.View = p.st.MainView
	if on, err := p.st.HidesEngagements(); !on || err != nil {
		t.Fatalf("a new data folder does not hide the engagements of others: %v %v", on, err)
	}
	dora := config.User{Username: "dora", Role: "director"}
	if err := p.st.CreateEngagement(store.Engagement{ID: "secret-client", Name: "Secret"}, dora.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	main := gs.Repo.Dir
	write(t, filepath.Join(main, ".yars", "rules", "scoped.yaml"), `- id: for-all
  target: title
  regex_forbid: 'SQLi'
  message: for all
- id: for-acme
  target: title
  regex_forbid: 'SQLi'
  message: for acme
  engagements: [acme]
- id: for-others
  target: title
  regex_forbid: 'SQLi'
  message: for others
  engagements: [secret-client]
`)
	gitT(t, main, "add", ".yars/rules/scoped.yaml")
	gitT(t, main, "commit", "-q", "-m", "rules")
	p.st.Invalidate("")

	mine, hers := cloneAs(t, p, "alice"), cloneAs(t, p, "dora")
	if b, err := os.ReadFile(filepath.Join(mine, ".yars", "rules", "scoped.yaml")); err != nil || strings.Contains(string(b), "secret-client") {
		t.Fatalf("alice's rule file: %v\n%s", err, b)
	}
	lint := func(clone string) string {
		t.Helper()
		var out bytes.Buffer
		if _, err := cmdLint([]string{"--data", clone, "acme"}, &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	got, want := lint(mine), lint(hers)
	if got != want || !strings.Contains(got, "for-all") || !strings.Contains(got, "for-acme") || strings.Contains(got, "for-others") {
		t.Errorf("yars lint on alice's clone:\n%s\non dora's:\n%s", got, want)
	}
}
