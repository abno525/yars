package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

// yars export names the engagement's testers, whichever findings it exports:
// the team's pentesters and the authors of all its findings, or the typed line.
func TestExportCLITesters(t *testing.T) {
	dir := exportFixture2(t)
	exporters := filepath.Join(dir, ".yars", "exporters")
	writeTestFile(t, filepath.Join(exporters, "dump.yaml"), "name: Dump\ntype: script\nscript: dump.sh\nextension: json\nstatuses: [complete]\n")
	if err := os.WriteFile(filepath.Join(exporters, "dump.sh"), []byte("#!/bin/sh\ncat\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	d := openDB(t, dir)
	for _, u := range []config.User{{Username: "alice", Role: "pentester"}, {Username: "carl", Role: "pentester"}} {
		if err := d.AddUser(u); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.AddMembers("acme", "alice", "bob"); err != nil {
		t.Fatal(err)
	}
	r, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(r, config.Default(), d)
	// drafts, which are not exported: one by u, who has no account, and a
	// withdrawn one by carl, who is not on the team
	xss, err := st.CreateFinding("acme", "XSS", gitrepo.Author{Name: "u", Email: "u@t"})
	if err != nil {
		t.Fatal(err)
	}
	// eve, who is not on the team any more, wrote on it too
	eve := config.User{Username: "eve", Role: "pentester"}
	if err := d.AddUser(eve); err != nil {
		t.Fatal(err)
	}
	if err := d.AddMembers("acme", "eve"); err != nil {
		t.Fatal(err)
	}
	dora := config.User{Username: "dora", Role: "director"}
	if err := st.SetCoAuthors("acme", xss.Dir, "", []string{"eve"}, dora); err != nil {
		t.Fatal(err)
	}
	if err := d.RemoveMember("acme", "eve"); err != nil {
		t.Fatal(err)
	}
	// and a word that nobody has as a username, as a file of 1.0 can have it:
	// a store without accounts takes it
	if err := store.New(r, config.Default(), nil).SetCoAuthors("acme", xss.Dir, "", []string{"eve", "none"}, config.User{Username: "u", Role: "pentester"}); err != nil {
		t.Fatal(err)
	}
	carl := config.User{Username: "carl", Role: "pentester"}
	ref, err := st.CreateFinding("acme", "Banner", carl.GitAuthor())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Withdraw("acme", ref.Dir, store.WithdrawAs{Type: "other"}, "no finding", dora, nil); err != nil {
		t.Fatal(err)
	}
	check := func(want string, args ...string) {
		t.Helper()
		out := filepath.Join(t.TempDir(), "r.json")
		var log bytes.Buffer
		if code, err := cmdExport(append([]string{"--data", dir, "--exporter", "dump", "--out", out, "acme"}, args...), &log); code != 0 || err != nil {
			t.Fatalf("code %d err %v: %s", code, err, log.String())
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Engagement struct{ Testers string }
			Findings   []struct{ ID string }
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		if doc.Engagement.Testers != want || len(doc.Findings) != 1 {
			t.Errorf("%v: testers %q of %d findings, want %q", args, doc.Engagement.Testers, len(doc.Findings), want)
		}
	}
	check("alice, eve, t, u")
	check("alice, eve, t, u", "F-001")
	e, err := st.Engagement("acme")
	if err != nil {
		t.Fatal(err)
	}
	e.Testers = "Alice Example, Ben Smith"
	if err := st.UpdateEngagement(e, config.User{Username: "dora", Role: "director"}); err != nil {
		t.Fatal(err)
	}
	check("Alice Example, Ben Smith")
}
