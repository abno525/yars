package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitserve"
	"github.com/abno525/yars/internal/rules"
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

// yars lint, yars mcp, yars hook install and yars lint --staged work on a
// clone that holds the account's own engagements only as they do on a
// director's clone.
func TestToolsOnViewClone(t *testing.T) {
	var gs *gitserve.Server
	p := newPushEnvWith(t, func(s *gitserve.Server) {
		gs = s
		st := store.New(s.Repo, config.Default(), nil)
		st.Linter = rules.NewEngine(rules.DirFor(s.Repo.Dir), config.Default())
		s.Lint = st.LintContent
	})
	gs.View = p.st.MainView
	d := p.st.DB()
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

	// the hook: a commit asks the server
	p.clone = mine
	useHookBin(t, hookBinary(t))
	var out bytes.Buffer
	if err := cmdHookInstall([]string{"--data", mine}, &out); err != nil || out.String() != "installed acme\n1 installed\n" {
		t.Fatalf("hook install: %v\n%s", err, out.String())
	}
	path := filepath.Join(mine, "engagements", "acme", "findings", "F-001-sqli", "finding.md")
	edit := func(impact string) {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		f, err := finding.Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		f.SetSection("Impact", impact)
		if err := os.WriteFile(path, f.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	edit("All of it.")
	if o, err := p.git("commit", "-qam", "impact"); err != nil || !strings.Contains(o, "for-acme") || !strings.Contains(o, "commit not blocked") {
		t.Errorf("a commit with the hook: %v\n%s", err, o)
	}

	// yars mcp: its own engagements, a finding, a commit, a push
	call := func(id, tool, args string) string {
		return `{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + args + `}}` + "\n"
	}
	in := call("1", "list_engagements", `{}`) +
		call("2", "create_finding", `{"engagement":"acme","title":"Open redirect"}`) +
		call("3", "update_section", `{"engagement":"acme","finding":"F-002","section":"Impact","body":"Written by the assistant."}`)
	out.Reset()
	if err := runMCP([]string{"--data", mine, "--user", "alice"}, strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	if o := out.String(); strings.Contains(o, "isError") || strings.Contains(o, "secret-client") || !strings.Contains(o, "acme") {
		t.Errorf("yars mcp:\n%s", o)
	}
	if o, err := p.git("push", "-q", "origin", "HEAD"); err != nil {
		t.Fatalf("the push: %v\n%s", err, o)
	}
	ref, err := p.st.Finding("acme", "F-002")
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := ref.F.Section("Impact"); !strings.Contains(b, "Written by the assistant.") {
		t.Errorf("the pushed finding: %q", b)
	}

	// taken off the team, the check says so and is not a clean one
	if err := d.RemoveMember("acme", "alice"); err != nil {
		t.Fatal(err)
	}
	edit("More of it.")
	if o, err := p.git("add", "-A"); err != nil {
		t.Fatal(o)
	}
	out.Reset()
	code, err := cmdLint([]string{"--staged", "--data", filepath.Join(mine, "engagements", "acme")}, &out)
	line := "yars: could not ask " + strings.TrimPrefix(p.url, "http://") + ": 404 Not Found: no such engagement, or you are not on its team; nothing checked\n"
	if err != nil || code != notChecked || out.String() != line {
		t.Errorf("lint --staged off the team: exit %d %v\n%s\nwant\n%s", code, err, out.String(), line)
	}
}
