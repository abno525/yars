package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/gitrepo"
)

// engagementRepo makes dir the repository of one engagement, as a clone of
// /git/e/<id> is: engagement.yaml and a finding at its root, committed.
func engagementRepo(t *testing.T, dir string) {
	t.Helper()
	r, err := gitrepo.Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"engagement.yaml":                "id: acme\nname: ACME\n",
		"findings/F-001-sqli/finding.md": "---\nid: F-001\ntitle: SQL injection\nauthor: alice\n---\n\n## Description\n\nx\n",
	}
	var paths []string
	for p, text := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	if err := r.Commit(paths, "engagement acme: create", gitrepo.Author{Name: "alice", Email: "alice@yars.local"}); err != nil {
		t.Fatal(err)
	}
}

// yars mcp on the repository of one engagement (a clone of /git/e/<id>, or
// engagements/<id> of a main clone given as --data) is refused at the start
// with what to clone instead: there it would list no engagement and find
// no finding. It answers nothing and writes nothing.
func TestMCPRefusesOneEngagementClone(t *testing.T) {
	alone := t.TempDir()
	engagementRepo(t, alone)
	main := t.TempDir()
	if err := initData(main); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(main, "engagements", "acme")
	engagementRepo(t, inside)
	hello := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_engagements","arguments":{}}}` + "\n"
	for _, dir := range []string{alone, inside} {
		head := func() string {
			h, err := (&gitrepo.Repo{Dir: dir}).Head()
			if err != nil {
				t.Fatal(err)
			}
			return h
		}
		before := head()
		var out bytes.Buffer
		err := runMCP([]string{"--data", dir, "--user", "alice"}, strings.NewReader(hello), &out)
		if err == nil || !strings.Contains(err.Error(), dir+" is the repository of one engagement") || !strings.Contains(err.Error(), "/git/yars") {
			t.Errorf("%s: err %v", dir, err)
		}
		if out.Len() != 0 || head() != before {
			t.Errorf("%s: answered %q, head moved %v", dir, out.String(), head() != before)
		}
	}
	// the main clone itself still serves
	var out bytes.Buffer
	if err := runMCP([]string{"--data", main, "--user", "alice"}, strings.NewReader(hello), &out); err != nil || !strings.Contains(out.String(), `"ok\":true`) {
		t.Fatalf("main clone: %v %s", err, out.String())
	}
}
