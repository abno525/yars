package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// 1.0 kept a co_authors key it did not know, whatever its value. After the
// upgrade such findings open, their files are as they were, an approval still
// counts, and a username in the key names a co-author.
func TestUpgradeCoAuthorsKey(t *testing.T) {
	dir := t.TempDir()
	unzipTo(t, filepath.Join("testdata", "m11-data.zip"), dir)
	eng := filepath.Join(dir, "engagements", "acme")
	files, err := filepath.Glob(filepath.Join(eng, "findings", "*", "finding.md"))
	if err != nil || len(files) != 2 {
		t.Fatalf("%v, %v", files, err)
	}
	slices.Sort(files) // F-001, F-002
	raw := map[string][]byte{}
	for i, key := range []string{"co_authors: pete\n", "co_authors: {x: y}\n"} {
		b, err := os.ReadFile(files[i])
		if err != nil {
			t.Fatal(err)
		}
		b = bytes.Replace(b, []byte("---\n"), []byte("---\n"+key), 1)
		if err := os.WriteFile(files[i], b, 0o644); err != nil {
			t.Fatal(err)
		}
		raw[files[i]] = b
	}
	gitOut(t, eng, "-c", "user.name=dora", "-c", "user.email=dora@yars.local", "commit", "-qam", "a key of their own")
	r, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, d, _, err := startData(r)
	if err != nil {
		t.Fatal(err)
	}
	// approved, by the hash of the file as it is
	if err := d.TxFor("acme", func(tx *db.Tx) error {
		return tx.PutState("acme", "F-001", db.State{Status: "complete", ApprovedHash: store.ApprovalHash(raw[files[0]])})
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	_, d, st, err := startData(r)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for p, want := range raw {
		if b, err := os.ReadFile(p); err != nil || !bytes.Equal(b, want) {
			t.Errorf("%s changed: %v\n%s", p, err, b)
		}
	}
	first, err := st.Finding("acme", "F-001")
	if err != nil {
		t.Fatal(err)
	}
	if m := first.F.Meta; m.Status != "complete" || !slices.Equal(m.CoAuthorNames(), []string{"pete"}) || !workflow.CanReport(config.User{Username: "pete", Role: "pentester"}, m) {
		t.Errorf("the first finding: %s, co-authors %q", m.Status, m.CoAuthorNames())
	}
	second, err := st.Finding("acme", "F-002")
	if err != nil {
		t.Fatal(err)
	}
	if m := second.F.Meta; len(m.CoAuthorNames()) != 0 {
		t.Errorf("the second finding: co-authors %q", m.CoAuthorNames())
	}
	// an edit of something else keeps the key
	if err := st.UpdateTitle("acme", second.Dir, "Open redirect after login", store.AuthorOf(config.User{Username: "dora"})); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(files[1]); !strings.Contains(string(b), "co_authors: {x: y}\n") {
		t.Errorf("the key after an edit:\n%s", b)
	}
}
