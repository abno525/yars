package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

// yars migrate changes nothing in a repository that is no data folder, nor in
// a clone of one with nothing to migrate, with or without its engagements.
func TestMigrateRefusesOtherFolders(t *testing.T) {
	other := t.TempDir()
	r, err := gitrepo.Init(other)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(other, "main.go"), "package main\n")
	if err := r.Commit([]string{"main.go"}, "first", system); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	if err := initData(dir); err != nil {
		t.Fatal(err)
	}
	mr, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	// a clone from before the engagement: its main repository does not list it
	late := filepath.Join(t.TempDir(), "late")
	gitT(t, dir, "clone", "-q", dir, late)
	st := store.New(mr, config.Default(), openDB(t, dir))
	if err := st.CreateEngagement(store.Engagement{ID: "acme", Name: "ACME"}, system); err != nil {
		t.Fatal(err)
	}
	if err := st.SyncPointers(); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(t.TempDir(), "plain")
	gitT(t, dir, "clone", "-q", dir, plain)
	whole := filepath.Join(t.TempDir(), "whole")
	gitT(t, dir, "clone", "-q", dir, whole)
	// a file somebody made in an engagement is nothing to migrate either
	noted := filepath.Join(t.TempDir(), "noted")
	gitT(t, dir, "clone", "-q", dir, noted)
	for _, c := range []string{late, whole, noted} {
		gitT(t, dir, "clone", "-q", filepath.Join(dir, "engagements", "acme"), filepath.Join(c, "engagements", "acme"))
	}
	fd := filepath.Join(noted, "engagements", "acme", "findings", "F-001-xss")
	if err := os.MkdirAll(fd, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(fd, "chat.jsonl"), "{}\n")

	const clone = "is a clone, not the server's data folder"
	for dir, want := range map[string]string{other: "is not a YARS data folder", plain: clone, whole: clone, late: clone, noted: clone} {
		head, err := gitIn(dir, "rev-parse", "HEAD")
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := cmdMigrate([]string{"--data", dir}, &out); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %s: %v\n%s", filepath.Base(dir), want, err, out.String())
		}
		if now, err := gitIn(dir, "rev-parse", "HEAD"); err != nil || now != head || exists(db.Path(dir)) {
			t.Errorf("%s: %s: changed: %v", filepath.Base(dir), want, err)
		}
	}
}

// A server's folder from before the database is migrated, with a git remote
// too.
func TestMigrateFolderWithRemote(t *testing.T) {
	dir := legacyRepo(t)
	gitT(t, dir, "remote", "add", "backup", "https://git.example/yars")
	var out bytes.Buffer
	if err := cmdMigrate([]string{"--data", dir}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if items := legacyItems(dir); len(items) != 0 {
		t.Errorf("still legacy: %v", items)
	}
}
