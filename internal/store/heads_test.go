package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWithoutSubmodule(t *testing.T) {
	acme, two, beta := SubmoduleEntry("acme"), SubmoduleEntry("acme-2"), SubmoduleEntry("beta")
	hand := strings.TrimSuffix(acme, "\n") + "\n\tupdate = none\n\t# a note\n"
	for _, tc := range []struct{ name, text, want string }{
		{"first", acme + two + beta, two + beta},
		{"middle", two + acme + beta, two + beta},
		{"last", two + beta + acme, two + beta},
		{"only", acme, ""},
		{"the ID is no prefix", two, two},
		{"a key added by hand", two + hand + beta, two + beta},
		{"another section", acme + "[core]\n\tx = y\n", "[core]\n\tx = y\n"},
		{"none", beta, beta},
		{"empty", "", ""},
		{"no newline at the end", beta + strings.TrimSuffix(acme, "\n"), beta},
		{"no newline at the end of another", acme + strings.TrimSuffix(beta, "\n"), strings.TrimSuffix(beta, "\n")},
		{"text before it stays", "# top\n\n" + acme + beta, "# top\n\n" + beta},
	} {
		if got := withoutSubmodule(tc.text, "acme"); got != tc.want {
			t.Errorf("%s: got\n%s\nwant\n%s", tc.name, got, tc.want)
		}
	}
}

// An engagement goes out of the main repo in one commit; what is left syncs
// as before.
func TestRemoveSubmodule(t *testing.T) {
	s, dir := withEngagement(t)
	if err := s.CreateEngagement(Engagement{ID: "beta", Name: "B"}, alice); err != nil {
		t.Fatal(err)
	}
	remove := func() error {
		defer s.LockMain()()
		return s.removeSubmodule("beta", "engagement beta: delete", System)
	}
	before, _ := os.ReadFile(filepath.Join(dir, ".gitmodules"))
	head := git(t, dir, "rev-parse", "HEAD")
	lock := filepath.Join(dir, ".git", "index.lock")
	os.WriteFile(lock, nil, 0o644)
	if err := remove(); err == nil {
		t.Fatal("no error with a locked index")
	}
	os.Remove(lock)
	if after, _ := os.ReadFile(filepath.Join(dir, ".gitmodules")); string(after) != string(before) {
		t.Errorf(".gitmodules left changed:\n%s", after)
	}
	if st := git(t, dir, "status", "--porcelain"); st != "" {
		t.Errorf("main repo dirty:\n%s", st)
	}

	if err := os.RemoveAll(filepath.Join(dir, "engagements", "beta")); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := remove(); err != nil {
			t.Fatal(err)
		}
		if err := s.SyncPointers(); err != nil {
			t.Fatal(err)
		}
	}
	if got := git(t, dir, "log", "--format=%an|%s", head+"..HEAD"); got != "yars|engagement beta: delete" {
		t.Errorf("commits since:\n%s", got)
	}
	if gm, _ := os.ReadFile(filepath.Join(dir, ".gitmodules")); string(gm) != SubmoduleEntry(eng) {
		t.Errorf(".gitmodules:\n%s", gm)
	}
	if links, err := s.repo.Gitlinks("HEAD", "engagements"); err != nil || len(links) != 1 || links[eng] == "" {
		t.Errorf("pointers %v %v", links, err)
	}
	if st := git(t, dir, "status", "--porcelain"); st != "" {
		t.Errorf("main repo dirty after it:\n%s", st)
	}
}
