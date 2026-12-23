package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/gitserve"
	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/notify"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/web"
)

// startData readies a data folder as a start of yars serve does, without a
// log: startConfig, then prepareData.
func startData(r *gitrepo.Repo) (config.Config, *db.DB, *store.Store, error) {
	cfg, err := startConfig(r)
	if err != nil {
		return config.Config{}, nil, nil, err
	}
	d, st, err := prepareData(r, cfg, nil)
	if err != nil {
		return config.Config{}, nil, nil, err
	}
	return cfg, d, st, nil
}

// A finding's folder that no commit holds (a stop between its write and its
// commit) is gone after the next start, and the log says so with the
// engagement and a count, not with the folder's name.
func TestStartRemovesUncommittedFindings(t *testing.T) {
	dir := t.TempDir()
	if err := initData(dir); err != nil {
		t.Fatal(err)
	}
	r, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, d, st, err := startData(r)
	if err != nil {
		t.Fatal(err)
	}
	a := gitrepo.Author{Name: "alice", Email: "alice@yars.local"}
	if err := st.CreateEngagement(store.Engagement{ID: "acme", Name: "ACME"}, a); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateFinding("acme", "SQL injection", a); err != nil {
		t.Fatal(err)
	}
	d.Close()
	left := filepath.Join(dir, "engagements", "acme", "findings", "F-009-leftover-private-title")
	if err := os.MkdirAll(left, 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(left, "finding.md"), []byte("---\nid: F-009\ntitle: Leftover private title\nauthor: alice\n---\n\n## Description\n\nx\n"), 0o600)

	cfg, err := startConfig(r)
	if err != nil {
		t.Fatal(err)
	}
	lg, out := logs.NewRecorder()
	d, st, err = prepareData(r, cfg, lg)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	refs, err := st.ListFindings("acme")
	if err != nil || len(refs) != 1 || refs[0].F.Meta.ID != "F-001" {
		t.Fatalf("findings after the start: %d %v", len(refs), err)
	}
	if _, err := os.Stat(left); !os.IsNotExist(err) {
		t.Fatal("the uncommitted folder is still there")
	}
	recs := out.With("start: uncommitted files were removed from an engagement's findings folder")
	if len(recs) != 1 || recs[0].Str("eng") != "acme" || recs[0].Str("count") != "1" {
		t.Fatalf("log:\n%s", out.Text())
	}
	if strings.Contains(strings.ToLower(out.Text()), "leftover") {
		t.Fatalf("the log names the folder:\n%s", out.Text())
	}
}

// A start after an engagement was made, with no finding in it yet, removes
// no file and says nothing: the engagement's empty findings folder is not a
// file a stop left.
func TestStartSaysNothingForEmptyFindingsFolder(t *testing.T) {
	dir := t.TempDir()
	if err := initData(dir); err != nil {
		t.Fatal(err)
	}
	r, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, d, st, err := startData(r)
	if err != nil {
		t.Fatal(err)
	}
	a := gitrepo.Author{Name: "alice", Email: "alice@yars.local"}
	if err := st.CreateEngagement(store.Engagement{ID: "acme", Name: "ACME"}, a); err != nil {
		t.Fatal(err)
	}
	d.Close()
	if fi, err := os.Stat(filepath.Join(dir, "engagements", "acme", "findings")); err != nil || !fi.IsDir() {
		t.Fatalf("a new engagement has no findings folder: %v", err)
	}
	cfg, err := startConfig(r)
	if err != nil {
		t.Fatal(err)
	}
	lg, out := logs.NewRecorder()
	d, st, err = prepareData(r, cfg, lg)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if n := len(out.With("start: uncommitted files were removed from an engagement's findings folder")); n != 0 {
		t.Fatalf("log:\n%s", out.Text())
	}
	if refs, err := st.ListFindings("acme"); err != nil || len(refs) != 0 {
		t.Fatalf("findings after the start: %d %v", len(refs), err)
	}
	if _, err := st.CreateFinding("acme", "SQL injection", a); err != nil {
		t.Fatalf("a finding after the start: %v", err)
	}
}

// A server from before the data folder's lock holds no lock, but answers on
// the status socket: a second start beside it is refused as beside a lock,
// before anything changes. A file that server has written and not yet
// committed stays, its journal row is neither replayed nor removed, and
// nothing is repaired. (The lock itself: TestServeRefusedWhileAnotherServes.)
func TestServeRefusedWhileSocketAnswers(t *testing.T) {
	r, _, _, _ := stoppedEdit(t)
	dir := r.Dir
	ln, err := net.Listen("unix", statusSocket(dir))
	if err != nil {
		t.Skipf("no Unix socket here: %v", err)
	}
	defer ln.Close()
	left := filepath.Join(dir, "engagements", "acme", "findings", "F-009-in-flight", "finding.md")
	os.MkdirAll(filepath.Dir(left), 0o700)
	os.WriteFile(left, []byte("---\nid: F-009\ntitle: In flight\nauthor: alice\n---\n\n## Description\n\nx\n"), 0o600)
	// an address in use: a start that got through would end at its listener
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	err = cmdServe([]string{"--data", dir, "--addr", busy.Addr().String()})
	if err == nil || err.Error() != "another yars serve runs on this data folder ("+dir+")" {
		t.Fatalf("a second start: %v", err)
	}
	if _, err := os.Stat(left); err != nil {
		t.Fatalf("the other server's file was removed: %v", err)
	}
	d := openDB(t, dir)
	if rows, err := d.Intents(); err != nil || len(rows) != 1 {
		t.Fatalf("journal %+v %v", rows, err)
	}
	if l, _, _ := d.AuditQuery(db.AuditFilter{Action: "system.repair", Limit: 5}); len(l) != 0 {
		t.Fatalf("audit %+v", l)
	}
}

// yars serve started by mistake in the root of a git repository that is no
// data folder (no .yars/config.yaml in its files or its last commit) stops
// before anything changes: an uncommitted change to a tracked file stays
// (the start's reset would discard it), no .yars is made and nothing
// listens.
func TestServeRefusesRepositoryThatIsNoDataFolder(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "project")
	r, err := gitrepo.Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "main.go")
	if err := os.WriteFile(p, []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.Commit([]string{"main.go"}, "first", system); err != nil {
		t.Fatal(err)
	}
	const edited = "package main\n\n// work not yet committed\n"
	if err := os.WriteFile(p, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	// an address in use: a start that got through would end at its listener
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	want := dir + " is not a YARS data folder (no .yars/config.yaml)"
	err = cmdServe([]string{"--data", dir, "--addr", busy.Addr().String()})
	if err == nil || err.Error() != want {
		t.Fatalf("a start in a repository that is no data folder: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != edited {
		t.Fatalf("the start reset the repository's work tree: %q", b)
	}
	if _, err := os.Lstat(filepath.Join(dir, ".yars")); !os.IsNotExist(err) {
		t.Fatalf("the refused start made .yars: %v", err)
	}
	// a .yars without config.yaml is no data folder either
	if err := os.Mkdir(filepath.Join(dir, ".yars"), 0o700); err != nil {
		t.Fatal(err)
	}
	err = cmdServe([]string{"--data", dir, "--addr", busy.Addr().String()})
	if err == nil || err.Error() != want {
		t.Fatalf("a start beside a .yars without config.yaml: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != edited {
		t.Fatalf("the start reset the repository's work tree: %q", b)
	}
	if ents, _ := os.ReadDir(filepath.Join(dir, ".yars")); len(ents) != 0 {
		t.Fatalf("the refused start wrote into .yars: %v", ents)
	}
}

// yars serve and the commands that write the server's database refuse a
// clone of the main repository (a git remote and no .yars/yars.db) before
// anything in it changes: an uncommitted change stays (the start's reset
// would discard it), and no database and no lock file is made.
func TestServeRefusesClone(t *testing.T) {
	r, _, _, _ := stoppedEdit(t)
	clone := filepath.Join(t.TempDir(), "clone")
	gitT(t, t.TempDir(), "clone", "-q", r.Dir, clone)
	p := config.ConfigPath(clone)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	edited := string(b) + "# not committed yet\n"
	if err := os.WriteFile(p, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	head, err := gitIn(clone, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	// an address in use: a start that got through would end at its listener
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	zip := filepath.Join(t.TempDir(), "b.zip")
	var out bytes.Buffer
	want := clone + " is a clone, not the server's data folder (it has a git remote and no .yars/yars.db)"
	for _, c := range []struct {
		name string
		run  func() error
	}{
		{"serve", func() error { return cmdServe([]string{"--data", clone, "--addr", busy.Addr().String()}) }},
		{"useradd", func() error {
			return cmdUseradd([]string{"--data", clone, "--role", "director", "ann"}, strings.NewReader("password-1\n"), &out)
		}},
		{"token list", func() error {
			_, err := cmdToken([]string{"list", "--data", clone}, &out)
			return err
		}},
		{"backup", func() error { return cmdBackup([]string{"--data", clone, "--out", zip}, &out) }},
	} {
		if err := c.run(); err == nil || err.Error() != want {
			t.Errorf("yars %s in a clone: %v", c.name, err)
		}
	}
	if b, _ := os.ReadFile(p); string(b) != edited {
		t.Errorf("the uncommitted change is gone: %q", b)
	}
	if now, err := gitIn(clone, "rev-parse", "HEAD"); err != nil || now != head {
		t.Errorf("HEAD was %s, is %s %v", head, now, err)
	}
	for _, p := range []string{db.Path(clone), dataLockPath(clone), zip} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("%s was made: %v", p, err)
		}
	}
}

// A git remote alone makes no clone: the server's folder, which has the
// database, starts with one (a mirror someone pushes to), and the start puts
// a changed file back as on any data folder.
func TestServeStartsOnDataFolderWithRemote(t *testing.T) {
	r, _, _, _ := stoppedEdit(t)
	gitT(t, r.Dir, "remote", "add", "mirror", "https://example.invalid/yars.git")
	want, err := os.ReadFile(config.ConfigPath(r.Dir))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config.ConfigPath(r.Dir), []byte("rubbish\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	// the start gets as far as its listener
	err = cmdServe([]string{"--data", r.Dir, "--addr", busy.Addr().String()})
	if err == nil || !strings.Contains(err.Error(), "listen") {
		t.Fatalf("a start on a data folder with a remote: %v", err)
	}
	if b, err := os.ReadFile(config.ConfigPath(r.Dir)); err != nil || !bytes.Equal(b, want) {
		t.Fatalf("config.yaml after the start: %q %v", b, err)
	}
}

// A git that a power loss killed leaves its lock file, in the main
// repository and in an engagement's, beside a changed file: the next start
// removes the old locks and puts the files back, as after any stop.
func TestServeStartsWithStaleGitLocks(t *testing.T) {
	r, fd, _, _ := stoppedEdit(t)
	eng := filepath.Join(r.Dir, "engagements", "acme")
	files := map[string]string{config.ConfigPath(r.Dir): "", filepath.Join(eng, "findings", fd, "finding.md"): ""}
	for p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		files[p] = string(b)
		if err := os.WriteFile(p, append(b, "\nnot in a commit\n"...), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	locks := []string{filepath.Join(r.Dir, ".git", "index.lock"), filepath.Join(eng, ".git", "index.lock")}
	old := time.Now().Add(-time.Hour)
	for _, p := range locks {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	// the start gets as far as its listener
	err = cmdServe([]string{"--data", r.Dir, "--addr", busy.Addr().String()})
	if err == nil || !strings.Contains(err.Error(), "listen") {
		t.Fatalf("a start with old git locks: %v", err)
	}
	for p, want := range files {
		if b, err := os.ReadFile(p); err != nil || string(b) != want {
			t.Errorf("%s after the start: %q %v", p, b, err)
		}
	}
	for _, p := range locks {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("%s is still there: %v", p, err)
		}
	}
}

// A lock file made just now may belong to a git that still runs: the start
// leaves it and waits, and goes on once it is gone.
func TestServeWaitsForAYoungGitLock(t *testing.T) {
	r, _, _, _ := stoppedEdit(t)
	lock := filepath.Join(r.Dir, ".git", "index.lock")
	write(t, lock, "")
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	done := make(chan error, 1)
	go func() { done <- cmdServe([]string{"--data", r.Dir, "--addr", busy.Addr().String()}) }()
	select {
	case err := <-done:
		t.Fatalf("the start did not wait for a new git lock: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := os.Remove(lock); err != nil {
		t.Errorf("the lock while the start waits: %v", err)
	}
	// the start gets as far as its listener
	if err := <-done; err == nil || !strings.Contains(err.Error(), "listen") {
		t.Fatalf("the start once the lock is gone: %v", err)
	}
}

// A root account that mirrors the data folder leaves refs the service account
// cannot read, or locks it cannot remove. No git of a start needs them, so
// the server starts.
func TestServeStartsWithLocksItCannotRemove(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("no folder is closed to this account")
	}
	for name, mode := range map[string]os.FileMode{"unreadable": 0, "read-only": 0o500} {
		t.Run(name, func(t *testing.T) {
			r, _, _, _ := stoppedEdit(t)
			refs := filepath.Join(r.Dir, ".git", "refs", "remotes", "mirror")
			lock, old := filepath.Join(refs, "main.lock"), time.Now().Add(-time.Hour)
			write(t, lock, "")
			if err := os.Chtimes(lock, old, old); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(refs, mode); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(refs, 0o700) })
			busy, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer busy.Close()
			// the start gets as far as its listener
			err = cmdServe([]string{"--data", r.Dir, "--addr", busy.Addr().String()})
			if err == nil || !strings.Contains(err.Error(), "listen") {
				t.Fatalf("the start: %v", err)
			}
		})
	}
}

// What could not be removed is one line, with the error.
func TestLogStaleLocksError(t *testing.T) {
	lg, out := logs.NewRecorder()
	logStaleLocks(lg, nil, errors.New("permission denied"))
	recs := out.With("start: git lock files are not removed")
	if len(recs) != 1 || len(out.Records()) != 1 || recs[0].Level != slog.LevelWarn || !strings.Contains(recs[0].Str("err"), "permission denied") {
		t.Fatalf("log:\n%s", out.Text())
	}
}

// The log has a line for each repository a lock file was removed from: the
// engagement (none for the main repository) and how many.
func TestLogStaleLocks(t *testing.T) {
	lg, out := logs.NewRecorder()
	logStaleLocks(lg, []gitserve.Cleaned{{N: 1}, {Eng: "acme", N: 2}}, nil)
	recs := out.With("start: git lock files that a stop left were removed")
	if len(recs) != 2 || len(out.Records()) != 2 {
		t.Fatalf("log:\n%s", out.Text())
	}
	if recs[0].Has("eng") || recs[0].Str("count") != "1" || recs[1].Str("eng") != "acme" || recs[1].Str("count") != "2" {
		t.Fatalf("log:\n%s", out.Text())
	}
	for _, r := range recs {
		if r.Level != slog.LevelWarn {
			t.Errorf("level %v", r.Level)
		}
	}
}

// A data folder whose .yars/config.yaml was deleted by hand is still one:
// its last commit holds the file, and the start puts it back as it undoes
// any edit made in place. A repository with no commit at all is none.
func TestServeStartsWithConfigDeletedByHand(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := initData(dir); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(config.ConfigPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(config.ConfigPath(dir)); err != nil {
		t.Fatal(err)
	}
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	// the start gets as far as its listener
	err = cmdServe([]string{"--data", dir, "--addr", busy.Addr().String()})
	if err == nil || !strings.Contains(err.Error(), "listen") {
		t.Fatalf("a start without config.yaml in the files: %v", err)
	}
	if b, err := os.ReadFile(config.ConfigPath(dir)); err != nil || !bytes.Equal(b, want) {
		t.Fatalf("config.yaml after the start: %q %v", b, err)
	}
	// git init alone, no commit: no data folder
	fresh := filepath.Join(t.TempDir(), "fresh")
	r, err := gitrepo.Init(fresh)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkDataFolder(r); err == nil || !strings.Contains(err.Error(), "is not a YARS data folder") {
		t.Fatalf("a repository without a commit: %v", err)
	}
}

// stoppedEdit builds a data folder as a server leaves it when it is stopped
// between a director's commit on an approved finding and the database write
// that carries the approval: the commit, the journal row put down before
// it, and the approval still for the old text. The database is closed.
func stoppedEdit(t *testing.T) (r *gitrepo.Repo, fd, fid, newHash string) {
	t.Helper()
	dir := t.TempDir()
	if err := initData(dir); err != nil {
		t.Fatal(err)
	}
	r, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, d, st, err := startData(r)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	a := gitrepo.Author{Name: "dora", Email: "dora@yars.local"}
	if err := st.CreateEngagement(store.Engagement{ID: "acme", Name: "ACME"}, a); err != nil {
		t.Fatal(err)
	}
	ref, err := st.CreateFinding("acme", "Private title of the finding", a)
	if err != nil {
		t.Fatal(err)
	}
	fd, fid = ref.Dir, ref.F.Meta.ID
	p := filepath.Join(dir, "engagements", "acme", "findings", fd, "finding.md")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	old := store.ApprovalHash(raw)
	if err := d.TxFor("acme", func(tx *db.Tx) error {
		return tx.PutState("acme", fid, db.State{Status: "complete", ApprovedHash: old})
	}); err != nil {
		t.Fatal(err)
	}
	edited := append(raw, []byte("\nChanged by the director.\n")...)
	newHash = store.ApprovalHash(edited)
	if err := d.PutIntent(db.Intent{Eng: "acme", Fid: fid, Kind: db.IntentCarry, Old: old, New: newHash}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, edited, 0o600); err != nil {
		t.Fatal(err)
	}
	er, err := st.EngRepo("acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := er.Commit([]string{"findings/" + fd + "/finding.md"}, fid+": edit Impact", a); err != nil {
		t.Fatal(err)
	}
	return r, fd, fid, newHash
}

// A start replays the database write a stop cut off after its commit: the
// approval of a director's edit follows the committed text. The repair is
// in the audit log and in one log line, by the finding's ID; the start's
// compare is kept for the System page. The next start does nothing.
func TestStartReplaysJournaledWrite(t *testing.T) {
	r, fd, fid, newHash := stoppedEdit(t)
	cfg, err := startConfig(r)
	if err != nil {
		t.Fatal(err)
	}
	lg, out := logs.NewRecorder()
	d, st, err := prepareData(r, cfg, lg)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := st.Finding("acme", fd)
	if err != nil {
		t.Fatal(err)
	}
	if ref.F.Meta.Status != "complete" || ref.Full != newHash {
		t.Fatalf("after the start the finding is %s (text of the commit: %v)", ref.F.Meta.Status, ref.Full == newHash)
	}
	l, _, err := d.AuditQuery(db.AuditFilter{Action: "system.repair", Limit: 5})
	if err != nil || len(l) != 1 || l[0].Actor != "yars" || l[0].Target != "acme/"+fid {
		t.Fatalf("audit %+v %v", l, err)
	}
	recs := out.With("start: a database write that a stop cut off was made")
	if len(recs) != 1 || recs[0].Str("eng") != "acme" || recs[0].Str("finding") != fid {
		t.Fatalf("log:\n%s", out.Text())
	}
	if strings.Contains(strings.ToLower(out.Text()), "private") {
		t.Fatalf("the log names the folder:\n%s", out.Text())
	}
	if res, ok := st.AtStart(); !ok || len(res.Replayed) != 1 || res.Replayed[0] != "acme/"+fid || res.Findings != 1 || res.Faults() != 0 {
		t.Fatalf("the start's result: %+v %v", res, ok)
	}
	d.Close()
	// the next start: nothing to do, nothing said
	lg, out = logs.NewRecorder()
	d, st, err = prepareData(r, cfg, lg)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if l, _, _ := d.AuditQuery(db.AuditFilter{Action: "system.repair", Limit: 5}); len(l) != 1 {
		t.Fatalf("audit after a second start: %+v", l)
	}
	if res, ok := st.AtStart(); !ok || len(res.Replayed) != 0 || len(out.Records()) != 0 {
		t.Fatalf("second start: %+v %v, log:\n%s", res, ok, out.Text())
	}
}

// The first start of 1.1 writes the retest results that 1.0 kept in the
// database into the findings' files, and says so once.
func TestStartMovesRetestResults(t *testing.T) {
	r := madeData(t, false)
	cfg, err := startConfig(r)
	if err != nil {
		t.Fatal(err)
	}
	start := func() (*db.DB, *store.Store, *logs.Recorder) {
		t.Helper()
		lg, out := logs.NewRecorder()
		d, st, err := prepareData(r, cfg, lg)
		if err != nil {
			t.Fatal(err)
		}
		return d, st, out
	}
	d, st, _ := start()
	ref, err := st.CreateFinding("acme", "SQL injection", gitrepo.Author{Name: "alice", Email: "alice@x"})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.TxFor("acme", func(tx *db.Tx) error {
		return tx.PutState("acme", "F-001", db.State{RetestSource: "old/F-001-x", RetestResult: "fixed"})
	}); err != nil {
		t.Fatal(err)
	}
	d.Close()
	d, st, out := start()
	if got, err := st.Finding("acme", ref.Dir); err != nil || got.F.Meta.RetestResult != "fixed" {
		t.Fatalf("after the start: the result is not in the file (%v)", err)
	}
	if l, _, err := d.AuditQuery(db.AuditFilter{Action: "system.results", Limit: 5}); err != nil || len(l) != 1 || l[0].Actor != "yars" || l[0].Target != "acme" {
		t.Fatalf("audit %+v %v", l, err)
	}
	if recs := out.Records(); len(recs) != 1 || recs[0].Str("eng") != "acme" {
		t.Fatalf("log:\n%s", out.Text())
	}
	// the main repository's pointer has the new commit
	er, err := st.EngRepo("acme")
	if err != nil {
		t.Fatal(err)
	}
	head, _ := er.Head()
	if link, _ := r.Gitlink("HEAD", "engagements/acme"); link != head {
		t.Fatalf("pointer %q, head %q", link, head)
	}
	d.Close()
	d, _, out = start()
	defer d.Close()
	if h, _ := er.Head(); h != head || len(out.Records()) != 0 {
		t.Fatalf("second start: a commit, or a log:\n%s", out.Text())
	}
}

// madeData is a data folder with the engagement acme, as a server leaves it.
// The database is closed.
func madeData(t *testing.T, simple bool) *gitrepo.Repo {
	t.Helper()
	dir := t.TempDir()
	if err := initDataMode(dir, simple); err != nil {
		t.Fatal(err)
	}
	r, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, d, st, err := startData(r)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := st.CreateEngagement(store.Engagement{ID: "acme", Name: "ACME"}, system); err != nil {
		t.Fatal(err)
	}
	return r
}

// startLogged is startData with the records of the log.
func startLogged(t *testing.T, r *gitrepo.Repo) (*db.DB, *store.Store, *logs.Recorder) {
	t.Helper()
	cfg, err := startConfig(r)
	if err != nil {
		t.Fatal(err)
	}
	lg, out := logs.NewRecorder()
	d, st, err := prepareData(r, cfg, lg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d, st, out
}

// headOf is the last commit of the repository at dir.
func headOf(t *testing.T, dir string) string {
	t.Helper()
	h, err := gitIn(dir, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	return h
}

const cutOffFinished = "start: an engagement that a stop cut off while it was made is finished"

// A stop at any step of an engagement's creation does not keep the server
// from starting: the start makes what is missing, its repository, its commit
// or its place in the main one, and logs it once.
func TestStartFinishesCutOffEngagement(t *testing.T) {
	repo := func(t *testing.T, abs string) *gitrepo.Repo {
		t.Helper()
		er, err := gitrepo.Init(abs)
		if err != nil {
			t.Fatal(err)
		}
		return er
	}
	committed := func(t *testing.T, abs string) {
		t.Helper()
		if err := repo(t, abs).Commit([]string{"engagement.yaml"}, "engagement new: create", system); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name string
		cut  func(t *testing.T, r *gitrepo.Repo, abs string)
	}{
		{"no repository", func(*testing.T, *gitrepo.Repo, string) {}},
		{"half a git init", func(t *testing.T, _ *gitrepo.Repo, abs string) {
			if err := os.MkdirAll(filepath.Join(abs, ".git", "objects"), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"nothing staged", func(t *testing.T, _ *gitrepo.Repo, abs string) { repo(t, abs) }},
		{"staged", func(t *testing.T, _ *gitrepo.Repo, abs string) {
			repo(t, abs)
			gitT(t, abs, "add", "engagement.yaml")
		}},
		{"committed", func(t *testing.T, _ *gitrepo.Repo, abs string) { committed(t, abs) }},
		{"staged in the main repository", func(t *testing.T, r *gitrepo.Repo, abs string) {
			committed(t, abs)
			gm := filepath.Join(r.Dir, ".gitmodules")
			b, err := os.ReadFile(gm)
			if err != nil {
				t.Fatal(err)
			}
			write(t, gm, string(b)+store.SubmoduleEntry("new"))
			gitT(t, r.Dir, "add", "-f", ".gitmodules", "engagements/new")
		}},
	} {
		for _, simple := range []bool{false, true} {
			t.Run(c.name+" simple="+strconv.FormatBool(simple), func(t *testing.T) {
				r := madeData(t, simple)
				acme, abs := filepath.Join(r.Dir, "engagements", "acme"), filepath.Join(r.Dir, "engagements", "new")
				before := headOf(t, acme)
				write(t, filepath.Join(abs, "engagement.yaml"), "name: New\ntype: pentest\n")
				if err := os.Mkdir(filepath.Join(abs, "findings"), 0o700); err != nil {
					t.Fatal(err)
				}
				c.cut(t, r, abs)

				d, st, out := startLogged(t, r)
				if e, err := st.Engagement("new"); err != nil || e.Name != "New" {
					t.Errorf("the engagement: %+v %v", e, err)
				}
				if items := legacyItems(r.Dir); len(items) != 0 {
					t.Errorf("still to migrate: %v", items)
				}
				if link, err := r.Gitlink("HEAD", "engagements/new"); err != nil || link != headOf(t, abs) {
					t.Errorf("the pointer is %q, HEAD %q, %v", link, headOf(t, abs), err)
				}
				for _, dir := range []string{r.Dir, abs} {
					if s, err := gitIn(dir, "status", "--porcelain"); err != nil || s != "" {
						t.Errorf("%s is not clean: %v\n%s", dir, err, s)
					}
				}
				if recs := out.With(cutOffFinished); len(recs) != 1 || recs[0].Str("eng") != "new" || recs[0].Level != slog.LevelWarn {
					t.Errorf("log:\n%s", out.Text())
				}
				if now := headOf(t, acme); now != before {
					t.Errorf("acme's HEAD was %s, is %s", before, now)
				}
				d.Close()
				if _, _, out := startLogged(t, r); len(out.With(cutOffFinished)) != 0 {
					t.Errorf("the second start:\n%s", out.Text())
				}
			})
		}
	}
}

// Every file of a cut-off engagement is committed, also one that an ignore
// rule matches (the main repository's .gitignore, the account's own ignore
// file): the same start removes what is in findings/ and in no commit.
func TestStartKeepsEveryFileOfACutOffEngagement(t *testing.T) {
	for _, own := range []bool{false, true} {
		t.Run("repository="+strconv.FormatBool(own), func(t *testing.T) {
			r := madeData(t, false)
			abs := filepath.Join(r.Dir, "engagements", "new")
			burp := filepath.Join(abs, "findings", "F-001-x", "attachments", "burp.log")
			write(t, filepath.Join(abs, "engagement.yaml"), "name: New\ntype: pentest\n")
			write(t, filepath.Join(abs, "findings", "F-001-x", "finding.md"), "---\nid: F-001\ntitle: X\nauthor: alice\n---\n\n## Description\n\nx\n")
			write(t, burp, "request")
			if own {
				if _, err := gitrepo.Init(abs); err != nil {
					t.Fatal(err)
				}
				excl := filepath.Join(t.TempDir(), "ignore")
				write(t, excl, "*.log\n")
				t.Setenv("GIT_CONFIG_COUNT", "1")
				t.Setenv("GIT_CONFIG_KEY_0", "core.excludesFile")
				t.Setenv("GIT_CONFIG_VALUE_0", excl)
			} else {
				b, err := os.ReadFile(filepath.Join(r.Dir, ".gitignore"))
				if err != nil {
					t.Fatal(err)
				}
				write(t, filepath.Join(r.Dir, ".gitignore"), string(b)+"*.log\n")
				gitT(t, r.Dir, "commit", "-qam", "ignore logs")
			}
			for _, start := range []string{"first", "second"} {
				d, _, _ := startLogged(t, r)
				d.Close()
				if b, err := os.ReadFile(burp); err != nil || string(b) != "request" {
					t.Fatalf("burp.log after the %s start: %q %v", start, b, err)
				}
				if files, err := gitIn(abs, "ls-files"); err != nil || !strings.Contains(files, "attachments/burp.log") {
					t.Fatalf("committed at the %s start: %v\n%s", start, err, files)
				}
			}
		})
	}
}

// A retest that a stop cut off while its findings were copied has no
// engagement.yaml: the start goes on, keeps the copies and lists no such
// engagement.
func TestStartHidesHalfCopiedRetest(t *testing.T) {
	r := madeData(t, false)
	p := filepath.Join(r.Dir, "engagements", "rt", "findings", "F-001-x", "finding.md")
	write(t, p, "---\nid: F-001\ntitle: X\nauthor: alice\n---\n\n## Description\n\nx\n")
	_, st, out := startLogged(t, r)
	if _, err := os.Stat(p); err != nil {
		t.Errorf("the copy: %v", err)
	}
	if recs := out.With(cutOffHidden); len(recs) != 1 || recs[0].Str("eng") != "rt" || recs[0].Level != slog.LevelWarn || len(out.With(cutOffFinished)) != 0 {
		t.Errorf("log:\n%s", out.Text())
	}
	if engs, err := st.ListEngagements(); err != nil || len(engs) != 1 || engs[0].ID != "acme" {
		t.Errorf("engagements: %+v %v", engs, err)
	}
}

const cutOffHidden = "start: an engagement that a stop cut off while it was made is not whole and is not listed"

// An older server wrote a retest's engagement.yaml before the copies, so one
// that it left half-copied looks whole. The database names every copy, as its
// rows come before the first file: a start, and yars migrate, list the retest
// only when each copy is there with its attachments. Nothing is deleted.
func TestStartHidesRetestThatMissesCopies(t *testing.T) {
	const meta = "name: RT\ntype: retest\nsource: acme\n"
	text := func(id string) string {
		return "---\nid: " + id + "\ntitle: X\nauthor: alice\n---\n\n## Description\n\nx\n"
	}
	// in the order they were written
	files := []struct{ name, body string }{
		{"engagement.yaml", meta},
		{"findings/F-001-x/finding.md", text("F-001")},
		{"findings/F-002-y/finding.md", text("F-002")},
		{"findings/F-002-y/attachments/burp.txt", "request"},
	}
	for _, c := range []struct {
		name   string
		copied int
		empty  bool // the last file, after a power loss
		whole  bool
	}{
		{"no copy", 1, false, false},
		{"a finding is missing", 2, false, false},
		{"an attachment is missing", 3, false, false},
		{"an attachment is empty", 4, true, false},
		{"whole", 4, false, true},
	} {
		for _, migrate := range []bool{false, true} {
			t.Run(c.name+" migrate="+strconv.FormatBool(migrate), func(t *testing.T) {
				r := madeData(t, false)
				acme, rt := filepath.Join(r.Dir, "engagements", "acme"), filepath.Join(r.Dir, "engagements", "rt")
				for _, f := range files[1:] {
					write(t, filepath.Join(acme, f.name), f.body)
				}
				// no attachment by the rules: it is copied into no retest
				write(t, filepath.Join(acme, "findings", "F-001-x", "attachments", ".keep"), "x")
				gitT(t, acme, "add", "findings")
				gitT(t, acme, "commit", "-qm", "findings")
				d := openDB(t, r.Dir)
				if err := d.TxFor("rt", func(tx *db.Tx) error {
					for id, dir := range map[string]string{"F-001": "F-001-x", "F-002": "F-002-y"} {
						if err := tx.PutState("rt", id, db.State{Status: "draft", RetestSource: "acme/" + dir}); err != nil {
							return err
						}
					}
					return tx.AddMembers("rt", "alice")
				}); err != nil {
					t.Fatal(err)
				}
				d.Close()
				for i, f := range files[:c.copied] {
					if c.empty && i == c.copied-1 {
						f.body = ""
					}
					write(t, filepath.Join(rt, f.name), f.body)
				}

				var said bytes.Buffer
				if migrate {
					if err := cmdMigrate([]string{"--data", r.Dir}, &said); err != nil {
						t.Fatal(err)
					}
				}
				d, st, out := startLogged(t, r)
				engs, err := st.ListEngagements()
				if listed := len(engs) == 2 && engs[1].ID == "rt"; err != nil || listed != c.whole {
					t.Errorf("engagements: %+v %v", engs, err)
				}
				hidden, finished := len(out.With(cutOffHidden)), len(out.With(cutOffFinished))
				switch {
				case migrate:
					if hidden+finished != 0 || strings.Contains(said.String(), "not listed") == c.whole {
						t.Errorf("yars migrate:\n%s\nlog:\n%s", said.String(), out.Text())
					}
				case c.whole && (hidden != 0 || finished != 1), !c.whole && (hidden != 1 || finished != 0):
					t.Errorf("log:\n%s", out.Text())
				}
				for _, f := range files[1:c.copied] {
					if _, err := os.Stat(filepath.Join(rt, f.name)); err != nil {
						t.Errorf("a copy is gone: %v", err)
					}
				}
				kept := "engagement.yaml.incomplete"
				if c.whole {
					kept = "engagement.yaml"
				}
				if b, err := os.ReadFile(filepath.Join(rt, kept)); err != nil || string(b) != meta {
					t.Errorf("%s: %q %v", kept, b, err)
				}
				if s, err := gitIn(rt, "status", "--porcelain"); err != nil || s != "" {
					t.Errorf("the retest is not clean: %v\n%s", err, s)
				}
				if items := legacyItems(r.Dir); len(items) != 0 {
					t.Errorf("still to migrate: %v", items)
				}
				d.Close()
				if _, _, out := startLogged(t, r); len(out.With(cutOffHidden))+len(out.With(cutOffFinished)) != 0 {
					t.Errorf("the second start:\n%s", out.Text())
				}
			})
		}
	}
}

// An older server cleared the rows of a deleted engagement with the same ID
// at the end of a creation. One cut off before that is finished without
// another's approvals, chat and team. A folder that has findings may be the
// one the rows are of: they stay.
func TestStartClearsOldRowsOfCutOffEngagement(t *testing.T) {
	for _, c := range []struct {
		name               string
		committed, finding bool
	}{{"no repository", false, false}, {"committed", true, false}, {"with a finding", false, true}} {
		t.Run(c.name, func(t *testing.T) {
			r := madeData(t, false)
			abs := filepath.Join(r.Dir, "engagements", "new")
			write(t, filepath.Join(abs, "engagement.yaml"), "name: New\ntype: pentest\n")
			if err := os.Mkdir(filepath.Join(abs, "findings"), 0o700); err != nil {
				t.Fatal(err)
			}
			if c.finding {
				write(t, filepath.Join(abs, "findings", "F-001-x", "finding.md"), "---\nid: F-001\ntitle: X\nauthor: alice\n---\n\n## Description\n\nx\n")
			}
			if c.committed {
				er, err := gitrepo.Init(abs)
				if err != nil {
					t.Fatal(err)
				}
				if err := er.Commit([]string{"engagement.yaml"}, "engagement new: create", system); err != nil {
					t.Fatal(err)
				}
			}
			d := openDB(t, r.Dir)
			if err := d.TxFor("new", func(tx *db.Tx) error {
				if err := tx.PutState("new", "F-001", db.State{Status: "complete", ApprovedHash: "old"}); err != nil {
					return err
				}
				return tx.AddMembers("new", "bob")
			}); err != nil {
				t.Fatal(err)
			}
			d.Close()

			d, st, _ := startLogged(t, r)
			if e, err := st.Engagement("new"); err != nil || e.Name != "New" {
				t.Errorf("the engagement: %+v %v", e, err)
			}
			ids, err := d.KnownIDs("new")
			if err != nil || (len(ids) == 1) != c.finding {
				t.Errorf("rows of %v %v", ids, err)
			}
			team, err := d.Members("new")
			if err != nil || (len(team) == 1) != c.finding {
				t.Errorf("team %v %v", team, err)
			}
		})
	}
}

// What is not clearly a creation that a stop cut off is refused as before:
// a copy of an engagement, whole or damaged, a repository with files that
// its commit does not hold, data from before the database. The refusal comes
// before anything changes, also in a cut-off engagement beside it.
func TestStartRefusesCopiedEngagement(t *testing.T) {
	copied := func(t *testing.T, r *gitrepo.Repo) {
		t.Helper()
		gitT(t, filepath.Join(r.Dir, "engagements"), "clone", "-q", "acme", "copy")
	}
	one := func(t *testing.T, abs string) {
		t.Helper()
		write(t, filepath.Join(abs, "engagement.yaml"), "name: Copy\ntype: pentest\n")
		er, err := gitrepo.Init(abs)
		if err != nil {
			t.Fatal(err)
		}
		if err := er.Commit([]string{"engagement.yaml"}, "first", system); err != nil {
			t.Fatal(err)
		}
	}
	loose := filepath.Join("findings", "F-001-x", "finding.md")
	for _, c := range []struct {
		name string
		file string // in the folder copy, and still there after
		make func(t *testing.T, r *gitrepo.Repo, abs string)
	}{
		{"a copy", "engagement.yaml", func(t *testing.T, r *gitrepo.Repo, _ string) { copied(t, r) }},
		{"a damaged copy", "engagement.yaml", func(t *testing.T, r *gitrepo.Repo, abs string) {
			copied(t, r)
			if err := os.Remove(filepath.Join(abs, ".git", "HEAD")); err != nil {
				t.Fatal(err)
			}
		}},
		{"a .git that is a file", "engagement.yaml", func(t *testing.T, _ *gitrepo.Repo, abs string) {
			write(t, filepath.Join(abs, "engagement.yaml"), "name: Copy\ntype: pentest\n")
			write(t, filepath.Join(abs, ".git"), "gitdir: nowhere\n")
		}},
		{"a file in no commit", loose, func(t *testing.T, _ *gitrepo.Repo, abs string) {
			one(t, abs)
			write(t, filepath.Join(abs, loose), "x")
			// git status says nothing of it then, unless it is asked to
			gitT(t, abs, "config", "status.showUntrackedFiles", "no")
		}},
		{"an ignored file in no commit", loose, func(t *testing.T, _ *gitrepo.Repo, abs string) {
			one(t, abs)
			write(t, filepath.Join(abs, loose), "x")
			write(t, filepath.Join(abs, ".git", "info", "exclude"), "*.md\n")
		}},
		{"accounts in a file", "engagement.yaml", func(t *testing.T, r *gitrepo.Repo, abs string) {
			write(t, filepath.Join(abs, "engagement.yaml"), "name: Copy\ntype: pentest\n")
			write(t, filepath.Join(r.Dir, ".yars", "users.yaml"), "users: []\n")
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, _, _, _ := stoppedEdit(t)
			abs := filepath.Join(r.Dir, "engagements", "copy")
			c.make(t, r, abs)
			write(t, filepath.Join(r.Dir, "engagements", "aaa", "engagement.yaml"), "name: A\ntype: pentest\n")
			head := headOf(t, r.Dir)
			_, d, _, err := startData(r)
			if err == nil {
				d.Close()
			}
			if err == nil || !strings.Contains(err.Error(), "yars migrate") {
				t.Errorf("the start: %v", err)
			}
			if now := headOf(t, r.Dir); now != head {
				t.Errorf("main's HEAD was %s, is %s", head, now)
			}
			if gm, err := os.ReadFile(filepath.Join(r.Dir, ".gitmodules")); err != nil || strings.Contains(string(gm), "engagements/copy") || strings.Contains(string(gm), "engagements/aaa") {
				t.Errorf(".gitmodules: %v\n%s", err, gm)
			}
			if ownRepo(r.Dir, "aaa") {
				t.Error("the folder beside it was made a repository")
			}
			if _, err := os.Stat(filepath.Join(abs, c.file)); err != nil {
				t.Errorf("a file of it is gone: %v", err)
			}
		})
	}
}

// An engagement whose files the main repository holds is from before each
// had a repository of its own: yars migrate keeps its history, so the start
// leaves it alone.
func TestStartRefusesEngagementFilesInMain(t *testing.T) {
	dir := t.TempDir()
	if err := initData(dir); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "engagements", "old", "engagement.yaml"), "name: Old\ntype: pentest\n")
	gitT(t, dir, "add", "engagements/old")
	gitT(t, dir, "commit", "-qm", "old layout")
	r, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	head := headOf(t, dir)
	_, d, _, err := startData(r)
	if err == nil {
		d.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "yars migrate") {
		t.Errorf("the start: %v", err)
	}
	if now := headOf(t, dir); now != head {
		t.Errorf("main's HEAD was %s, is %s", head, now)
	}
	if ownRepo(dir, "old") {
		t.Error("the engagement was made a repository")
	}
}

// An engagement that the main repository points at and whose .git is gone has
// lost its history: the start refuses it and makes no new one in its place.
func TestStartRefusesEngagementWithoutItsRepository(t *testing.T) {
	r := madeData(t, false)
	if err := os.RemoveAll(filepath.Join(r.Dir, "engagements", "acme", ".git")); err != nil {
		t.Fatal(err)
	}
	head := headOf(t, r.Dir)
	_, d, _, err := startData(r)
	if err == nil {
		d.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "yars migrate") {
		t.Errorf("the start: %v", err)
	}
	if now := headOf(t, r.Dir); now != head {
		t.Errorf("main's HEAD was %s, is %s", head, now)
	}
	if ownRepo(r.Dir, "acme") {
		t.Error("the engagement got a new repository")
	}
}

// A certificate needs its key and the key its certificate.
func TestServeTLSFlagsNeedBoth(t *testing.T) {
	data := t.TempDir() // never the real default folder, even if the check broke
	for _, args := range [][]string{{"--tls-cert", "x"}, {"--tls-key", "y"}} {
		err := cmdServe(append([]string{"--data", data}, args...))
		if err == nil || err.Error() != "--tls-cert and --tls-key go together" {
			t.Fatalf("%v: err %v", args, err)
		}
	}
	if err := cmdServe([]string{"--data", data, "--https", "--tls-cert", "x"}); err == nil || !strings.Contains(err.Error(), "go together") {
		t.Fatalf("--https with only a certificate: %v", err)
	}
	// a certificate that does not load stops before the data folder is read
	err := cmdServe([]string{"--data", data, "--tls-cert", "missing.pem", "--tls-key", "missing.key"})
	if err == nil || !strings.HasPrefix(err.Error(), "--tls-cert, --tls-key:") {
		t.Fatalf("missing certificate: %v", err)
	}
}

// A start without accounts makes a setup code and logs it, with the way to
// make the first admin from the shell (which needs no code); a start with an
// account makes none and logs nothing, so /setup stays closed.
func TestServeSetupCode(t *testing.T) {
	dir := t.TempDir()
	if err := initData(dir); err != nil {
		t.Fatal(err)
	}
	d := openDB(t, dir)
	lg, out := logs.NewRecorder()
	code := firstRunCode(d, config.Default(), dir, lg)
	recs := out.Records()
	if len(code) != 14 || len(recs) != 1 || recs[0].Str("setup_code") != code {
		t.Fatalf("code %q, log:\n%s", code, out.Text())
	}
	if !strings.Contains(recs[0].Msg, "/setup") || recs[0].Str("command") != "yars useradd --data "+dir+" --role director --admin <name>" {
		t.Fatalf("log:\n%s", out.Text())
	}
	if again := firstRunCode(d, config.Default(), dir, lg); again == code {
		t.Fatal("two starts made the same code")
	}
	// the simple workflow has no roles
	out.Reset()
	simple := config.Default()
	simple.Workflow = config.WorkflowSimple
	if firstRunCode(d, simple, dir, lg); strings.Contains(out.Text(), "--role") || !strings.Contains(out.Text(), "--admin <name>") {
		t.Fatalf("simple log:\n%s", out.Text())
	}
	// the code is written whatever log.level says: /setup needs it
	var stderr bytes.Buffer
	cfg := config.Default()
	cfg.Log.Level = "error"
	quiet, _ := serverLog(&stderr, cfg, "")
	quiet.Warn("hidden at error")
	code = firstRunCode(d, cfg, dir, quiet)
	if got := stderr.String(); strings.Contains(got, "hidden") || !strings.Contains(got, "setup_code="+code) || strings.Count(got, "\n") != 1 {
		t.Fatalf("log.level error: code %q, log:\n%s", code, got)
	}
	// the first admin made from the shell, as the README has it: no code
	pw, err := auth.HashPassword("long enough pw")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.AddUser(config.User{Username: "ann", Role: "director", IsAdmin: true, PasswordHash: pw}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := firstRunCode(d, config.Default(), dir, lg); code != "" || len(out.Records()) != 0 {
		t.Fatalf("with an account: code %q, log:\n%s", code, out.Text())
	}
}

// A start without base_url says so once, naming the key; with it, nothing.
func TestServeWarnsWithoutBaseURL(t *testing.T) {
	lg, out := logs.NewRecorder()
	cfg := config.Default()
	warnNoBaseURL(cfg, lg)
	if recs := out.Records(); len(recs) != 1 || recs[0].Level != slog.LevelWarn || !strings.Contains(recs[0].Msg, "base_url is not set in .yars/config.yaml") {
		t.Fatalf("log:\n%s", out.Text())
	}
	// with SMTP set it also says that no mail is sent
	out.Reset()
	cfg.SMTP = config.SMTPConfig{Host: "mail.example", Port: 25, From: "yars@acme.example"}
	warnNoBaseURL(cfg, lg)
	if recs := out.With("smtp is set but base_url is not: no notification email is sent until base_url is set"); len(recs) != 1 || recs[0].Level != slog.LevelWarn || len(out.Records()) != 2 {
		t.Fatalf("log:\n%s", out.Text())
	}
	if cfg.MailOn() {
		t.Fatal("mail is on without base_url")
	}
	out.Reset()
	cfg.BaseURL = "https://yars.example.com"
	if warnNoBaseURL(cfg, lg); len(out.Records()) != 0 || !cfg.MailOn() {
		t.Fatalf("with base_url:\n%s", out.Text())
	}
}

// log.level and log.format of config.yaml shape the service log; --log-level
// goes over the file's level. A word that is no level stops the start with
// the key (or the flag) in the message, before the database is opened.
func TestServeLogLevelAndFormat(t *testing.T) {
	line := func(cfg config.Config, flag string) string {
		var buf bytes.Buffer
		lg, _ := serverLog(&buf, cfg, flag)
		lg.Debug("d")
		lg.Info("i")
		lg.Warn("w")
		return buf.String()
	}
	cfg := config.Default()
	if got := line(cfg, ""); strings.Contains(got, "msg=d") || !strings.Contains(got, "level=INFO msg=i") {
		t.Errorf("default: %q", got)
	}
	cfg.Log.Level = "warn"
	if got := line(cfg, ""); strings.Contains(got, "msg=i") || !strings.Contains(got, "level=WARN msg=w") {
		t.Errorf("log.level warn: %q", got)
	}
	if got := line(cfg, "debug"); !strings.Contains(got, "msg=d") {
		t.Errorf("--log-level debug over log.level warn: %q", got)
	}
	cfg.Log.Format = "json"
	if got := line(cfg, ""); !strings.HasPrefix(got, "{") || !strings.Contains(got, `"msg":"w"`) {
		t.Errorf("log.format json: %q", got)
	}

	// a bad flag: before the data folder is read
	err := cmdServe([]string{"--data", t.TempDir(), "--log-level", "loud"})
	if err == nil || err.Error() != `--log-level "loud" must be debug, info, warn or error` {
		t.Fatalf("--log-level loud: %v", err)
	}
	// a bad key in config.yaml: the start stops and names it
	dir := t.TempDir()
	if err := initData(dir); err != nil {
		t.Fatal(err)
	}
	r, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for body, want := range map[string]string{
		"log:\n  level: loud\n":  `config: log.level "loud" must be debug, info, warn or error`,
		"log:\n  format: xml\n":  `config: log.format "xml" must be text or json`,
		"log:\n  level: DEBUG\n": `config: log.level "DEBUG" must be debug, info, warn or error`,
	} {
		if err := os.WriteFile(config.ConfigPath(dir), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := r.Commit([]string{".yars/config.yaml"}, "config", system); err != nil {
			t.Fatal(err)
		}
		err := cmdServe([]string{"--data", dir, "--addr", "127.0.0.1:0"})
		if err == nil || err.Error() != want {
			t.Fatalf("%q: %v", body, err)
		}
	}
}

// The line of a start names the version, the schema, the workflow, the
// address and which optional parts are on (AI, SMTP, pandoc), as yes or no:
// never a key, a variable's name or value, a host or a login.
func TestServeStartLine(t *testing.T) {
	dir := t.TempDir()
	if err := initData(dir); err != nil {
		t.Fatal(err)
	}
	r, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	start := func(body string) logs.Record {
		t.Helper()
		if err := os.WriteFile(config.ConfigPath(dir), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := r.Commit([]string{".yars/config.yaml"}, "config", system); err != nil {
			t.Fatal(err)
		}
		cfg, d, st, err := startData(r)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		srv, err := serverParts(r, cfg, d, st, nil, "yars", true, "")
		if err != nil {
			t.Fatal(err)
		}
		srv.HTTPServer("127.0.0.1:0")
		defer srv.Close()
		lg, out := logs.NewRecorder()
		logStart(lg, srv, cfg, dir, "127.0.0.1:8443", true)
		recs := out.With("yars serving")
		if len(recs) != 1 || len(out.Records()) != 1 || recs[0].Level != slog.LevelInfo {
			t.Fatalf("log:\n%s", out.Text())
		}
		if text := out.Text(); strings.Contains(text, "zq") || strings.Contains(text, "YARS_TEST") {
			t.Fatalf("the start line holds a key, a name or a host:\n%s", text)
		}
		return recs[0]
	}
	t.Setenv("YARS_TEST_AI_KEY", "zqaikey7f3kq")
	t.Setenv("YARS_TEST_SMTP_PW", "zqsmtppw7f3kq")
	const smtpOn = "smtp:\n  host: zqsmtphost7f3kq.example\n  port: 587\n  from: yars@zqfrom7f3kq.example\n  username: zqsmtpuser7f3kq\n  password_env: YARS_TEST_SMTP_PW\n"
	on := start("ai:\n  provider: openai\n  base_url: https://zqaihost7f3kq.example/v1\n  model: zqmodel7f3kq\n  api_key_env: YARS_TEST_AI_KEY\n" +
		"base_url: https://zqbase7f3kq.example\n" + smtpOn)
	// SMTP without base_url sends no mail: the line says so
	if half := start(smtpOn); half.Attrs["smtp"] != false {
		t.Fatalf("line with SMTP and no base_url: %s", half)
	}
	if on.Str("version") != buildVersion() || on.Str("schema") != strconv.Itoa(db.SchemaVersion) || on.Str("workflow") != "standard" ||
		on.Str("addr") != "127.0.0.1:8443" || on.Str("data") != dir || on.Attrs["https"] != true || on.Attrs["ai"] != true || on.Attrs["smtp"] != true || !on.Has("pandoc") {
		t.Fatalf("line: %s", on)
	}
	if off := start("base_url: https://yars.example.com\n"); off.Attrs["ai"] != false || off.Attrs["smtp"] != false {
		t.Fatalf("line without AI and SMTP: %s", off)
	}
}

// What net/http itself logs goes to the server's logger, never to the
// process-wide standard one.
func TestServeHTTPErrorLog(t *testing.T) {
	lg, out := logs.NewRecorder()
	hs := (&web.Server{Auth: auth.New(nil), Logger: lg}).HTTPServer("127.0.0.1:0")
	if hs.ErrorLog == nil {
		t.Fatal("the http.Server has no ErrorLog")
	}
	hs.ErrorLog.Print("http: TLS handshake error from 192.0.2.1:1: EOF\n")
	recs := out.With("http server")
	if len(recs) != 1 || recs[0].Level != slog.LevelWarn || recs[0].Str("err") != "http: TLS handshake error from 192.0.2.1:1: EOF" {
		t.Fatalf("log:\n%s", out.Text())
	}
}

// A data folder that asks for CVSS 4.0 does not start: this build has no score
// for it.
func TestServeRefuses40Yet(t *testing.T) {
	dir := t.TempDir()
	if err := initData(dir); err != nil {
		t.Fatal(err)
	}
	r, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config.ConfigPath(dir), []byte("cvss:\n  version: \"4.0\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := r.Commit([]string{".yars/config.yaml"}, "config", system); err != nil {
		t.Fatal(err)
	}
	err = cmdServe([]string{"--data", dir, "--addr", "127.0.0.1:0"})
	if err == nil || !strings.Contains(err.Error(), `cvss.version "4.0" is not supported (only 3.1)`) {
		t.Fatalf("serve: %v", err)
	}
}

// A config.yaml that names a variable without the YARS_ prefix stops the
// start, before the database is opened, with the key and the fix; the fix
// committed in the data folder (as the message says) starts.
func TestServeRefusesOtherEnvNames(t *testing.T) {
	dir := t.TempDir()
	if err := initData(dir); err != nil {
		t.Fatal(err)
	}
	r, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	commit := func(name string) {
		t.Helper()
		if err := os.WriteFile(config.ConfigPath(dir), []byte("ai:\n  provider: openai\n  base_url: https://llm.example/v1\n  api_key_env: "+name+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := r.Commit([]string{".yars/config.yaml"}, "config", system); err != nil {
			t.Fatal(err)
		}
	}
	commit("OPENAI_API_KEY")
	err = cmdServe([]string{"--data", dir, "--addr", "127.0.0.1:0"})
	if err == nil {
		t.Fatal("served")
	}
	for _, want := range []string{"ai.api_key_env", `"OPENAI_API_KEY"`, "YARS_OPENAI_API_KEY", "commit"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("%q lacks %q", err, want)
		}
	}
	commit("YARS_OPENAI_API_KEY")
	cfg, err := startConfig(r)
	if err != nil {
		t.Fatalf("after the fix: %v", err)
	}
	d, _, err := prepareData(r, cfg, nil)
	if err != nil {
		t.Fatalf("after the fix: %v", err)
	}
	d.Close()
	if cfg.AI.APIKeyEnv != "YARS_OPENAI_API_KEY" {
		t.Fatalf("config %+v", cfg.AI)
	}
}

// The push hook gets no AI key: AI rules do not run on a push.
func TestHookEnvHasNoAIKey(t *testing.T) {
	dir := t.TempDir()
	if err := initData(dir); err != nil {
		t.Fatal(err)
	}
	r, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	d := openDB(t, dir)
	cfg := config.Default()
	cfg.AI.APIKeyEnv = "YARS_AI_KEY"
	t.Setenv("YARS_AI_KEY", "sk-secret")
	st := store.New(r, cfg, d)
	au := auth.New(d)
	gs := gitServer(r, au, auth.NewTokens(d), st, "yars", func(string) {})
	if len(gs.InheritEnv) != 0 {
		t.Fatalf("the hook inherits %v", gs.InheritEnv)
	}
	// M30: the lint endpoint is on; it runs in the server, with every rule
	if gs.Lint == nil {
		t.Fatal("the git server has no lint endpoint")
	}
	if _, err := gs.Lint(context.Background(), "nope", []byte("---\nid: F-001\ntitle: x\n---\n"), rules.All); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("lint of an unknown engagement: %v", err)
	}
	// so are the reserved numbers, with the team's sections
	if gs.Reserve == nil || gs.Sections == nil {
		t.Fatal("the git server has no reserve endpoint")
	}
	if _, err := gs.Reserve("nope", 1, config.User{Username: "dora", Role: "director"}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a number of an unknown engagement: %v", err)
	}
	if got := gs.Sections(); !slices.Equal(got, cfg.Sections) {
		t.Fatalf("sections %q", got)
	}
}

// Told to stop, the server finishes the request in flight, ends open event
// streams, refuses new connections and closes the database.
func TestServeStopsCleanly(t *testing.T) {
	dir := t.TempDir()
	if err := initData(dir); err != nil {
		t.Fatal(err)
	}
	r, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(r.Dir)
	if err != nil {
		t.Fatal(err)
	}
	d, err := dataDB(r.Dir)
	if err != nil {
		t.Fatal(err)
	}
	pw, err := auth.HashPassword("pw")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.AddUser(config.User{Username: "ann", Role: "director", PasswordHash: pw}); err != nil {
		t.Fatal(err)
	}
	st := store.New(r, cfg, d)
	au := auth.New(d)
	tok, ok := au.Login("ann", "pw")
	if !ok {
		t.Fatal("login failed")
	}
	srv := &web.Server{Store: st, Index: index.New(st, r), Auth: au, Cfg: cfg}
	hs := srv.HTTPServer("127.0.0.1:0")
	inner := hs.Handler
	started := make(chan struct{})
	var once sync.Once
	hs.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/slow" {
			once.Do(func() { close(started) })
			time.Sleep(200 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
			return
		}
		inner.ServeHTTP(w, req)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serve(ctx, ln, hs, srv, st, d) }()

	// an open page's event stream
	req, _ := http.NewRequest("GET", "http://"+addr+"/events", nil)
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: tok})
	stream, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	if stream.StatusCode != http.StatusOK {
		t.Fatalf("events %d", stream.StatusCode)
	}
	if _, err := bufio.NewReader(stream.Body).ReadString('\n'); err != nil {
		t.Fatal(err)
	}

	got := make(chan int, 1)
	go func() {
		resp, err := http.Get("http://" + addr + "/slow")
		if err != nil {
			got <- -1
			return
		}
		resp.Body.Close()
		got <- resp.StatusCode
	}()
	<-started // the request is in flight
	cancel()
	if code := <-got; code != http.StatusOK {
		t.Fatalf("the request in flight got %d", code)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not return within 5 s")
	}
	if c, err := net.Dial("tcp", addr); err == nil {
		c.Close()
		t.Fatal("the server still accepts connections")
	}
	if err := d.Ping(); err == nil {
		t.Fatal("the database is still open")
	}
}

// sentMailer records the address of each mail it is given.
type sentMailer struct {
	mu sync.Mutex
	to []string
}

func (m *sentMailer) Send(to, _, _ string) error {
	m.mu.Lock()
	m.to = append(m.to, to)
	m.mu.Unlock()
	return nil
}

// A notice made by a request that finishes in the stop's grace is mailed
// before the server ends: the mail waits for the requests in flight.
func TestServeMailsNoticeOfTheStop(t *testing.T) {
	dir := t.TempDir()
	if err := initData(dir); err != nil {
		t.Fatal(err)
	}
	r, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(r.Dir)
	if err != nil {
		t.Fatal(err)
	}
	d, err := dataDB(r.Dir)
	if err != nil {
		t.Fatal(err)
	}
	pen := config.User{Username: "pen1", Role: "pentester", Email: "pen1@acme.example"}
	if err := d.AddUser(pen); err != nil {
		t.Fatal(err)
	}
	if err := d.SetNotify("pen1", notify.Approved, "email", true); err != nil {
		t.Fatal(err)
	}
	st := store.New(r, cfg, d)
	m := &sentMailer{}
	// the server's window: a notice waits up to an hour for others
	n := &notify.Notifier{DB: d, Users: func() []config.User { return []config.User{pen} }, Mail: m, Batch: time.Hour,
		BaseURL: func() string { return "https://yars.example.com" }}
	srv := &web.Server{Store: st, Index: index.New(st, r), Auth: auth.New(d), Cfg: cfg, Notifier: n}
	hs := srv.HTTPServer("127.0.0.1:0")
	inner := hs.Handler
	held, hold := make(chan struct{}), make(chan struct{})
	var once sync.Once
	hs.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/approve" {
			once.Do(func() { close(held) })
			<-hold
			// the approval ends in the grace: its author is told
			n.Handle(store.Event{Kind: store.EventStatus, Action: "approve", Eng: "acme", Dir: "F-001-x", Fid: "F-001", Author: "pen1", Actor: "dir1"})
			w.WriteHeader(http.StatusOK)
			return
		}
		inner.ServeHTTP(w, req)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serve(ctx, ln, hs, srv, st, d) }()
	go func() {
		if resp, err := http.Get("http://" + addr + "/approve"); err == nil {
			resp.Body.Close()
		}
	}()
	<-held // the request is in flight
	cancel()
	// the stop has begun once the server takes no new connection
	deadline := time.Now().Add(10 * time.Second)
	for {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			break
		}
		c.Close()
		if time.Now().After(deadline) {
			close(hold)
			t.Fatal("the server still accepts connections")
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(hold)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("serve did not return")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.to) != 1 || m.to[0] != "pen1@acme.example" {
		t.Fatalf("mails to %v", m.to)
	}
}

// holdLinter holds each check run until a token comes on release.
type holdLinter struct {
	release chan struct{}
	began   atomic.Int32
}

func (l *holdLinter) Lint(_ context.Context, _ *finding.Finding, k rules.Kind) []rules.Violation {
	if k == rules.All {
		l.began.Add(1)
		<-l.release
	}
	return nil
}

// Q3: told to stop, the server drops the queued checks (failed as
// interrupted) at once, before the requests in flight end, so none starts
// in their grace; it waits only for the run under way.
func TestServeDropsQueuedChecks(t *testing.T) {
	dir := t.TempDir()
	if err := initData(dir); err != nil {
		t.Fatal(err)
	}
	r, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	d, err := dataDB(r.Dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Checks.MaxRunning = 1
	st := store.New(r, cfg, d)
	l := &holdLinter{release: make(chan struct{})}
	st.Linter = l
	a := gitrepo.Author{Name: "ann", Email: "ann@yars.local"}
	if err := st.CreateEngagement(store.Engagement{ID: "acme", Name: "ACME"}, a); err != nil {
		t.Fatal(err)
	}
	u := config.User{Username: "ann", Role: "director"}
	var runs []db.CheckRun
	for _, title := range []string{"One", "Two"} {
		f, err := st.CreateFinding("acme", title, a)
		if err != nil {
			t.Fatal(err)
		}
		run, err := st.StartCheck("acme", f.Dir, u)
		if err != nil {
			t.Fatal(err)
		}
		runs = append(runs, run)
	}
	if runs[1].State != store.RunQueued {
		t.Fatalf("second run %+v", runs[1])
	}
	srv := &web.Server{Store: st, Index: index.New(st, r), Auth: auth.New(d), Cfg: cfg}
	hs := srv.HTTPServer("127.0.0.1:0")
	inner := hs.Handler
	held, hold := make(chan struct{}), make(chan struct{})
	var once sync.Once
	hs.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/slow" {
			once.Do(func() { close(held) })
			<-hold
			return
		}
		inner.ServeHTTP(w, req)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, ln, hs, srv, st, d) }()
	go func() {
		if resp, err := http.Get("http://" + ln.Addr().String() + "/slow"); err == nil {
			resp.Body.Close()
		}
	}()
	<-held // a request in flight
	cancel()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if run, err := d.Run(runs[1].ID); err == nil && run.State == db.RunFailed && run.Error == "interrupted" {
			break
		}
		if time.Now().After(deadline) {
			close(hold)
			close(l.release)
			t.Fatal("the queued run was not dropped while a request was in flight")
		}
		time.Sleep(10 * time.Millisecond)
	}
	l.release <- struct{}{} // the run under way ends within the request's grace
	close(hold)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		close(l.release)
		t.Fatal("serve waits for the queued run")
	}
	if n := l.began.Load(); n != 1 {
		t.Fatalf("%d runs began", n)
	}
}
