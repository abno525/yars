package backup

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

var alice = gitrepo.Author{Name: "alice", Email: "alice@yars.local"}

// dataFolder builds a data folder as the server keeps one: the main repo,
// the database at .yars/yars.db and one engagement repo per id, each with
// one finding.
func dataFolder(t *testing.T, engs ...string) (string, *db.DB, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	r, err := gitrepo.Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".yars"), 0o755); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(filepath.Join(dir, ".yars", "yars.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	st := store.New(r, config.Default(), d)
	for _, id := range engs {
		if err := st.CreateEngagement(store.Engagement{ID: id, Name: strings.ToUpper(id)}, alice); err != nil {
			t.Fatal(err)
		}
		if _, err := st.CreateFinding(id, "SQL injection", alice); err != nil {
			t.Fatal(err)
		}
	}
	return dir, d, st
}

// zipOf writes a backup of dir and opens it.
func zipOf(t *testing.T, dir string, d *db.DB, l Locker, o Options) *zip.Reader {
	t.Helper()
	var buf bytes.Buffer
	n, err := Write(&buf, dir, d, l, o)
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(buf.Len()) {
		t.Fatalf("Write reported %d bytes, wrote %d", n, buf.Len())
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	return zr
}

func entry(zr *zip.Reader, name string) *zip.File {
	for _, f := range zr.File {
		if f.Name == name {
			return f
		}
	}
	return nil
}

// attachPcap attaches a capture of n random bytes to F-001 of engagement id,
// as an upload does, and returns the bytes and their path in the data folder.
func attachPcap(t *testing.T, st *store.Store, id string, n int) ([]byte, string) {
	t.Helper()
	data := make([]byte, n)
	rand.Read(data)
	copy(data, "\xd4\xc3\xb2\xa1\x02\x00\x04\x00")
	if _, err := st.AddFile(id, "F-001", "cap.pcap", bytes.NewReader(data), alice); err != nil {
		t.Fatal(err)
	}
	return data, fmt.Sprintf(".yars/evidence/%s/%x", id, sha256.Sum256(data))
}

// bodyOf reads a ZIP entry.
func bodyOf(t *testing.T, f *zip.File) []byte {
	t.Helper()
	rc, err := f.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestWriteHasSnapshotNotLiveDB(t *testing.T) {
	dir, d, _ := dataFolder(t, "acme")
	// the live database is in WAL mode: its -wal and -shm files exist
	if _, err := os.Stat(filepath.Join(dir, ".yars", "yars.db-wal")); err != nil {
		t.Fatalf("no live WAL file to leave out: %v", err)
	}
	zr := zipOf(t, dir, d, nil, Options{})
	// one database entry, the snapshot, added last
	var dbs []int
	for i, f := range zr.File {
		if f.Name == ".yars/yars.db" {
			dbs = append(dbs, i)
		}
	}
	if len(dbs) != 1 || dbs[0] != len(zr.File)-1 {
		t.Fatalf(".yars/yars.db entries at %v of %d", dbs, len(zr.File))
	}
	for _, f := range zr.File {
		if strings.HasSuffix(f.Name, "-wal") || strings.HasSuffix(f.Name, "-shm") {
			t.Errorf("backup holds %s", f.Name)
		}
	}
	if entry(zr, "engagements/acme/.git/HEAD") == nil {
		t.Error("the engagement repo is missing")
	}
}

func TestWriteKeyOnlyWhenAsked(t *testing.T) {
	dir, d, _ := dataFolder(t, "acme")
	if err := os.WriteFile(filepath.Join(dir, ".yars", "secret.key"), []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if entry(zipOf(t, dir, d, nil, Options{WithKey: false}), ".yars/secret.key") != nil {
		t.Error("the key is in a backup without --key")
	}
	if entry(zipOf(t, dir, d, nil, Options{WithKey: true}), ".yars/secret.key") == nil {
		t.Error("the key is missing from a backup with --key")
	}
}

func TestWriteSkipsSymlinksAndSnapshots(t *testing.T) {
	dir, d, _ := dataFolder(t, "acme")
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".yars", "yars.db.before-v18"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	// a linked engagement folder
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(dir, "engagements", "evil")); err != nil {
		t.Fatal(err)
	}
	zr := zipOf(t, dir, d, nil, Options{})
	for _, name := range []string{"link.txt", ".yars/yars.db.before-v18", "engagements/evil/outside.txt", "engagements/evil/"} {
		if entry(zr, name) != nil {
			t.Errorf("backup holds %s", name)
		}
	}
}

// A file that a commit removes between listing and copying (git's own
// temporary files) is left out, not an error: the command line copies
// without locks.
func TestWriteSkipsVanishedFile(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	b := &writer{zw: zw, root: t.TempDir()}
	p := filepath.Join(b.root, "tmp_obj_1")
	if err := os.WriteFile(p, []byte("x"), 0o444); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(p)
	if err := b.add(p, "tmp_obj_1", info); err != nil {
		t.Fatalf("a vanished file is an error: %v", err)
	}
	zw.Close()
	zr, _ := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if len(zr.File) != 0 {
		t.Fatalf("entries %v", zr.File)
	}
}

// The walk leaves out a file or a folder removed after its folder was
// listed (a commit renaming git's temporary objects).
func TestWriteWalkSkipsVanished(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"keep.txt", "gone.txt", "gonedir/x.txt"} {
		os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o755)
		if err := os.WriteFile(filepath.Join(root, p), []byte(p), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	b := &writer{zw: zw, root: root, beforeInfo: func(p string) {
		if n := filepath.Base(p); n == "gone.txt" || n == "gonedir" {
			os.RemoveAll(p)
		}
	}}
	if err := b.walk(root, false); err != nil {
		t.Fatalf("a vanished entry is an error: %v", err)
	}
	zw.Close()
	zr, _ := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	if strings.Join(names, ",") != "keep.txt" {
		t.Fatalf("entries %v", names)
	}
}

// The database in a backup is private, as the live one is.
func TestWriteDatabaseEntryPrivate(t *testing.T) {
	dir, d, _ := dataFolder(t, "acme")
	f := entry(zipOf(t, dir, d, nil, Options{}), ".yars/yars.db")
	if f == nil || f.Mode().Perm() != 0o600 {
		t.Fatalf("database entry %v", f)
	}
}

// A linked engagements folder is not followed.
func TestWriteSkipsLinkedEngagementsFolder(t *testing.T) {
	dir, d, _ := dataFolder(t)
	elsewhere := t.TempDir()
	if err := os.MkdirAll(filepath.Join(elsewhere, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(elsewhere, "x", "f.txt"), []byte("f"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(dir, "engagements")); err != nil {
		t.Fatal(err)
	}
	for _, f := range zipOf(t, dir, d, nil, Options{}).File {
		if strings.HasPrefix(f.Name, "engagements") {
			t.Errorf("backup holds %s", f.Name)
		}
	}
}

// A data folder reached through a link is backed up whole.
func TestWriteThroughLinkedDataFolder(t *testing.T) {
	dir, d, _ := dataFolder(t, "acme")
	link := filepath.Join(t.TempDir(), "data")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	zr := zipOf(t, link, d, nil, Options{})
	for _, name := range []string{".git/HEAD", "engagements/acme/.git/HEAD", ".yars/yars.db"} {
		if entry(zr, name) == nil {
			t.Errorf("backup lacks %s", name)
		}
	}
}

func TestWriteKeepsExecBit(t *testing.T) {
	dir, d, _ := dataFolder(t, "acme")
	rules := filepath.Join(dir, ".yars", "rules")
	if err := os.MkdirAll(rules, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rules, "check.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	f := entry(zipOf(t, dir, d, nil, Options{}), ".yars/rules/check.sh")
	if f == nil {
		t.Fatal("the rule script is missing")
	}
	if f.Mode()&0o111 != 0o111 {
		t.Errorf("mode %v: the executable bits are lost", f.Mode())
	}
}

// recLocker records each lock taken and released, and writes a marker file
// into the locked repository saying whether its lock is held: a copy made
// under the lock holds "locked".
type recLocker struct {
	t   *testing.T
	dir string
	log []string
}

func (l *recLocker) mark(rel, s string) {
	if err := os.WriteFile(filepath.Join(l.dir, rel), []byte(s), 0o644); err != nil {
		l.t.Fatal(err)
	}
}

func (l *recLocker) LockMain() func() {
	l.log = append(l.log, "lock main")
	l.mark("lock.txt", "locked")
	return func() { l.mark("lock.txt", "free"); l.log = append(l.log, "unlock main") }
}

func (l *recLocker) LockEngagement(id string) func() {
	l.log = append(l.log, "lock "+id)
	rel := filepath.Join("engagements", id, "lock.txt")
	l.mark(rel, "locked")
	return func() { l.mark(rel, "free"); l.log = append(l.log, "unlock "+id) }
}

func TestWriteHoldsLocks(t *testing.T) {
	dir, d, _ := dataFolder(t, "acme", "beta")
	l := &recLocker{t: t, dir: dir}
	zr := zipOf(t, dir, d, l, Options{})
	want := []string{"lock main", "unlock main", "lock acme", "unlock acme", "lock beta", "unlock beta"}
	if strings.Join(l.log, ",") != strings.Join(want, ",") {
		t.Fatalf("locks %v, want %v", l.log, want)
	}
	for _, name := range []string{"lock.txt", "engagements/acme/lock.txt", "engagements/beta/lock.txt"} {
		f := entry(zr, name)
		if f == nil {
			t.Fatalf("backup lacks %s", name)
		}
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		if string(b) != "locked" {
			t.Errorf("%s copied while its lock was %s", name, b)
		}
	}
}

// A backup holds the files kept outside git, once each and after the pointers
// to them; a file whose upload is under way is not one yet.
func TestWriteEvidence(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	data, rel := attachPcap(t, st, "acme", 5000)
	if err := os.WriteFile(filepath.Join(dir, ".yars", "evidence", "acme", ".tmp-0011223344556677"), data[:100], 0o600); err != nil {
		t.Fatal(err)
	}
	zr := zipOf(t, dir, d, nil, Options{})
	at := map[string][]int{}
	for i, f := range zr.File {
		at[f.Name] = append(at[f.Name], i)
		if strings.Contains(f.Name, ".tmp-") {
			t.Errorf("backup holds %s", f.Name)
		}
	}
	if len(at[rel]) != 1 || len(at[".yars/evidence/acme/"]) != 1 {
		t.Fatalf("the evidence is in the ZIP %d times, its folder %d", len(at[rel]), len(at[".yars/evidence/acme/"]))
	}
	f := zr.File[at[rel][0]]
	if !bytes.Equal(bodyOf(t, f), data) || f.Mode().Perm() != 0o600 {
		t.Errorf("the bytes differ, or the mode %v", f.Mode())
	}
	refs, err := st.ListFindings("acme")
	if err != nil {
		t.Fatal(err)
	}
	ptr := at["engagements/acme/findings/"+refs[0].Dir+"/attachments/cap.pcap"]
	if len(ptr) != 1 || ptr[0] > at[rel][0] {
		t.Errorf("the pointer at %v, its bytes at %v", ptr, at[rel])
	}
}

// Evidence can be gigabytes: no edit waits while it is copied.
func TestWriteEvidenceWithoutLock(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	const size = 4 << 20
	attachPcap(t, st, "acme", size)
	l := &recLocker{t: t, dir: dir}
	w := &lockedBytes{l: l}
	n, err := Write(w, dir, d, l, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if n < size || w.held >= size/2 {
		t.Fatalf("%d of %d bytes were written while a lock was held", w.held, n)
	}
}

// issueReport keeps a file of n random bytes as version 0.1 of engagement id,
// its extension ext, and returns the bytes and their path in the data folder.
func issueReport(t *testing.T, st *store.Store, id, ext string, n int) ([]byte, string) {
	t.Helper()
	data := make([]byte, n)
	rand.Read(data)
	if _, err := st.AddIssue(t.Context(), store.NewIssue{Eng: id, Version: "0.1", Status: store.IssueDraft, Note: "First draft", Filename: id + "-0.1-draft" + ext, Data: data, At: time.Now()},
		config.User{Username: "dora", Role: "director"}); err != nil {
		t.Fatal(err)
	}
	return data, ".yars/issued/" + id + "/0.1" + ext
}

// A backup holds each issued report once. A file that a crash left half
// written is no report. No edit waits while the files are copied.
func TestWriteIssued(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	const size = 4 << 20
	data, rel := issueReport(t, st, "acme", ".pdf", size)
	if err := os.WriteFile(filepath.Join(dir, ".yars", "issued", "acme", ".0.2.pdf.yars-tmp"), data[:100], 0o600); err != nil {
		t.Fatal(err)
	}
	n := map[string]int{}
	zr := zipOf(t, dir, d, nil, Options{})
	for _, f := range zr.File {
		n[f.Name]++
		if strings.HasSuffix(f.Name, ".yars-tmp") {
			t.Errorf("backup holds %s", f.Name)
		}
	}
	if n[rel] != 1 || n[".yars/issued/acme/"] != 1 {
		t.Fatalf("the report is in the ZIP %d times, its folder %d", n[rel], n[".yars/issued/acme/"])
	}
	if f := entry(zr, rel); !bytes.Equal(bodyOf(t, f), data) || f.Mode().Perm() != 0o600 {
		t.Errorf("the bytes differ, or the mode %v", f.Mode())
	}
	l := &recLocker{t: t, dir: dir}
	w := &lockedBytes{l: l}
	if _, err := Write(w, dir, d, l, Options{}); err != nil {
		t.Fatal(err)
	}
	if w.held >= size/2 {
		t.Errorf("%d bytes were written while a lock was held", w.held)
	}
}

// lockedBytes counts the bytes written while l holds a lock.
type lockedBytes struct {
	l    *recLocker
	held int
}

func (w *lockedBytes) Write(p []byte) (int, error) {
	if n := len(w.l.log); n > 0 && strings.HasPrefix(w.l.log[n-1], "lock ") {
		w.held += len(p)
	}
	return len(p), nil
}

// The work folder holds the copies of a backup that runs beside this one: none
// of it is in the ZIP, and it is not even read.
func TestWriteLeavesOutWork(t *testing.T) {
	dir, d, _ := dataFolder(t, "acme")
	run := filepath.Join(dir, filepath.FromSlash(WorkDir), "yars-backup-1")
	for _, p := range []string{"backup.zip", "yars-verify-2/data/.yars/yars.db", "yars-verify-2/data/.git/HEAD"} {
		p = filepath.Join(run, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if os.Geteuid() != 0 { // root reads every folder
		shut := filepath.Join(run, "shut")
		if err := os.Mkdir(shut, 0o000); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(shut, 0o700)
	}
	zr := zipOf(t, dir, d, nil, Options{WithKey: true})
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, WorkDir) {
			t.Errorf("backup holds %s", f.Name)
		}
	}
	if entry(zr, "engagements/acme/.git/HEAD") == nil || entry(zr, dbEntry) == nil {
		t.Error("the rest is not there")
	}
}

func TestSkip(t *testing.T) {
	for rel, want := range map[string]bool{
		".yars/yars.db":            true,
		".yars/yars.db-wal":        true,
		".yars/yars.db-shm":        true,
		".yars/yars.db-journal":    true,
		".yars/yars.db.before-v18": true,
		".yars/secret.key":         true,
		".yars/config.yaml":        false,
		"engagements/acme/x.md":    false,
		// a git lock caught mid-commit would stop every commit after a restore
		".git/index.lock": true,
		"engagements/acme/.git/refs/heads/main.lock": true,
		"engagements/acme/.git/config":               false,
		"engagements/acme/findings/001-x/yarn.lock":  false,
		// evidence whose upload is under way
		".yars/evidence/acme/.tmp-0011223344556677": true,
		".yars/evidence/acme/0a1b":                  false,
		".yars/rules/.tmp-x":                        false,
		// an issued report that is being written
		".yars/issued/acme/.1.0.pdf.yars-tmp": true,
		".yars/issued/acme/1.0.pdf":           false,
		// the working copies of a backup
		".yars/work":                                      true,
		".yars/work/yars-backup-1/backup.zip":             true,
		".yars/work/yars-backup-1/yars-verify-2/data/x":   true,
		".yars/works.yaml":                                false,
		".yars/workflow/x":                                false,
		"engagements/acme/findings/001-x/.yars/work/x":    false,
		"engagements/acme/findings/001-x/work/finding.md": false,
	} {
		if got := Skip(rel, false); got != want {
			t.Errorf("Skip(%q, false) = %v, want %v", rel, got, want)
		}
	}
	if !Skip(".yars/work", true) || !Skip(".yars/work/x/yars.db", true) {
		t.Error("the work folder is in a backup with the key")
	}
	if Skip(".yars/secret.key", true) {
		t.Error("the key is skipped although asked for")
	}
}
