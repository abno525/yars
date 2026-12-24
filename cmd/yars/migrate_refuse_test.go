package main

import (
	"bytes"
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
	gitT(t, dir, "clone", "-q", filepath.Join(dir, "engagements", "acme"), filepath.Join(whole, "engagements", "acme"))

	const clone = "is a clone, not the server's data folder"
	for dir, want := range map[string]string{other: "is not a YARS data folder", plain: clone, whole: clone} {
		head, err := gitIn(dir, "rev-parse", "HEAD")
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := cmdMigrate([]string{"--data", dir}, &out); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v\n%s", want, err, out.String())
		}
		if now, err := gitIn(dir, "rev-parse", "HEAD"); err != nil || now != head || exists(db.Path(dir)) {
			t.Errorf("%s: changed: %v", want, err)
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
