package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/gitrepo"
)

// refusingProject is a git project with one commit, work that is not
// committed, a file that is staged, and a hook that refuses every commit.
func refusingProject(t *testing.T, hook string) (r *gitrepo.Repo, hookFile string) {
	t.Helper()
	dir := t.TempDir()
	r, err := gitrepo.Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "work.txt"), "committed\n")
	write(t, filepath.Join(dir, ".gitignore"), "node_modules/\n")
	if err := r.Commit([]string{"work.txt", ".gitignore"}, "first", system); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "work.txt"), "not committed\n")
	write(t, filepath.Join(dir, "staged.txt"), "staged\n")
	if _, err := gitIn(dir, "add", "staged.txt"); err != nil {
		t.Fatal(err)
	}
	hookFile = filepath.Join(dir, ".git", "hooks", hook)
	if err := os.MkdirAll(filepath.Dir(hookFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hookFile, []byte("#!/bin/sh\necho refused by the project >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return r, hookFile
}

// An init whose commit the project's hook refuses leaves the project as it
// was: its files, what is staged, no .yars. Without the hook the same command
// works.
func TestFailedInitTakesBackWhatItWrote(t *testing.T) {
	for _, hook := range []string{"pre-commit", "commit-msg"} {
		t.Run(hook, func(t *testing.T) {
			r, file := refusingProject(t, hook)
			before, err := gitIn(r.Dir, "status", "--porcelain", "--ignored")
			if err != nil {
				t.Fatal(err)
			}
			for range 2 { // the second is no "already initialised"
				if err := initDataMode(r.Dir, false); err == nil || !strings.Contains(err.Error(), "refused by the project") {
					t.Fatalf("yars init: %v", err)
				}
				if after, err := gitIn(r.Dir, "status", "--porcelain", "--ignored"); err != nil || after != before {
					t.Fatalf("after it: %v\n%s\nbefore:\n%s", err, after, before)
				}
				for _, p := range []string{".yars", "engagements"} {
					if exists(filepath.Join(r.Dir, p)) {
						t.Errorf("%s is there after it", p)
					}
				}
				if b, err := os.ReadFile(filepath.Join(r.Dir, ".gitignore")); err != nil || string(b) != "node_modules/\n" {
					t.Errorf(".gitignore after it: %q %v", b, err)
				}
			}
			if err := checkDataFolder(r); err == nil || !strings.Contains(err.Error(), "is not a YARS data folder") {
				t.Errorf("yars serve there: %v", err)
			}
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
			if err := initDataMode(r.Dir, false); err != nil {
				t.Fatalf("yars init without the hook: %v", err)
			}
			if b, err := os.ReadFile(filepath.Join(r.Dir, "work.txt")); err != nil || string(b) != "not committed\n" {
				t.Errorf("work.txt after it: %q %v", b, err)
			}
		})
	}
}

// Files of the project where init writes its own are the project's again, and
// a folder that was no repository is none after it.
func TestFailedInitKeepsTheProjectsFiles(t *testing.T) {
	r, _ := refusingProject(t, "pre-commit")
	own := filepath.Join(r.Dir, ".yars", "exporters", "docx.yaml")
	if err := os.MkdirAll(filepath.Dir(own), 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, own, "name: mine\n")
	// the copy an upgrade kept of a database that is gone
	old := filepath.Join(r.Dir, ".yars", "yars.db.before-v38")
	write(t, old, "a copy\n")
	if err := initDataMode(r.Dir, true); err == nil {
		t.Fatal("yars init passed the hook")
	}
	for p, want := range map[string]string{own: "name: mine\n", old: "a copy\n"} {
		if b, err := os.ReadFile(p); err != nil || string(b) != want {
			t.Errorf("%s: %q %v", filepath.Base(p), b, err)
		}
	}
	if ents, err := os.ReadDir(filepath.Join(r.Dir, ".yars")); err != nil || len(ents) != 2 {
		t.Errorf(".yars after it: %v %v", ents, err)
	}

	// a folder with a file where init needs a folder
	dir := t.TempDir()
	write(t, filepath.Join(dir, "engagements"), "a file\n")
	if err := initDataMode(dir, false); err == nil {
		t.Fatal("yars init passed a file in the way")
	}
	if ents, err := os.ReadDir(dir); err != nil || len(ents) != 1 {
		t.Errorf("in the folder after it: %v %v", ents, err)
	}
}

// A folder whose config.yaml is in no commit is not started: the start would
// throw the file away, with everything else that is not committed.
func TestStartRefusesAnUncommittedConfig(t *testing.T) {
	r, _ := refusingProject(t, "pre-commit")
	for _, staged := range []bool{false, true} {
		if err := os.MkdirAll(filepath.Join(r.Dir, ".yars"), 0o700); err != nil {
			t.Fatal(err)
		}
		write(t, config.ConfigPath(r.Dir), "severities: [high]\n")
		if staged {
			if _, err := gitIn(r.Dir, "add", ".yars/config.yaml"); err != nil {
				t.Fatal(err)
			}
		}
		err := cmdServe([]string{"--data", r.Dir, "--addr", "127.0.0.1:0"})
		if err == nil || !strings.Contains(err.Error(), ".yars/config.yaml is not in the last commit") {
			t.Fatalf("staged %v: %v", staged, err)
		}
		for name, want := range map[string]string{"work.txt": "not committed\n", ".yars/config.yaml": "severities: [high]\n"} {
			if b, err := os.ReadFile(filepath.Join(r.Dir, name)); err != nil || !bytes.Equal(b, []byte(want)) {
				t.Errorf("staged %v: %s after it: %q %v", staged, name, b, err)
			}
		}
	}
}
