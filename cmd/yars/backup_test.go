package main

import (
	"archive/zip"
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/abno525/yars/internal/backup"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/seal"
	"github.com/abno525/yars/internal/store"
)

// dataWithFinding is an initialised data folder with one engagement and one
// finding.
func dataWithFinding(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := initData(dir); err != nil {
		t.Fatal(err)
	}
	r, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(r, config.Default(), openDB(t, dir))
	a := gitrepo.Author{Name: "t", Email: "t@t"}
	if err := st.CreateEngagement(store.Engagement{ID: "acme", Name: "ACME"}, a); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateFinding("acme", "SQL injection", a); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestBackupWritesVerifiedZip(t *testing.T) {
	dir := dataWithFinding(t)
	out := filepath.Join(t.TempDir(), "b.zip")
	var log bytes.Buffer
	if err := cmdBackup([]string{"--data", dir, "--out", out}, &log); err != nil {
		t.Fatal(err)
	}
	rep, err := backup.Verify(out)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Engagements != 1 || rep.Findings != 1 || rep.HasKey {
		t.Fatalf("report %+v", rep)
	}
	if _, err := os.Stat(out + ".part"); !os.IsNotExist(err) {
		t.Fatal("the .part file is left behind")
	}
	if !strings.HasPrefix(log.String(), "wrote "+out+" (") || !strings.Contains(log.String(), "1 engagement, 1 finding)") {
		t.Fatalf("output %q", log.String())
	}
	l, _ := openDB(t, dir).AuditLog(1)
	if len(l) != 1 || l[0].Actor != "cli" || l[0].Action != "backup" || !strings.HasPrefix(l[0].Detail, "without key · ") {
		t.Fatalf("audit %+v", l)
	}
	// --key puts the secret key in
	withKey := filepath.Join(t.TempDir(), "k.zip")
	if err := cmdBackup([]string{"--data", dir, "--key", "--out", withKey}, &log); err != nil {
		t.Fatal(err)
	}
	if rep, err := backup.Verify(withKey); err != nil || !rep.HasKey {
		t.Fatalf("with key %+v %v", rep, err)
	}
}

func TestBackupRefusesExistingOut(t *testing.T) {
	dir := dataWithFinding(t)
	out := filepath.Join(t.TempDir(), "b.zip")
	if err := os.WriteFile(out, []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := cmdBackup([]string{"--data", dir, "--out", out}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "exists already") {
		t.Fatalf("err %v", err)
	}
	if b, _ := os.ReadFile(out); string(b) != "mine" {
		t.Fatal("the file was overwritten")
	}
	if err := cmdBackup([]string{"--data", dir}, &bytes.Buffer{}); err == nil {
		t.Fatal("no --out accepted")
	}
}

func TestBackupRetriesInconsistent(t *testing.T) {
	dir := dataWithFinding(t)
	defer func(v func(string, string) (backup.Report, error)) { verifyBackup = v }(verifyBackup)

	runs := 0
	verifyBackup = func(p, _ string) (backup.Report, error) {
		runs++
		if runs < 3 {
			return backup.Report{}, errors.New("engagements/acme: missing blob")
		}
		return backup.Verify(p)
	}
	out := filepath.Join(t.TempDir(), "b.zip")
	if err := cmdBackup([]string{"--data", dir, "--out", out}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if runs != 3 {
		t.Fatalf("verified %d times", runs)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatal(err)
	}

	// a server that writes breaks each copy in another place
	runs = 0
	verifyBackup = func(string, string) (backup.Report, error) {
		runs++
		return backup.Report{}, fmt.Errorf("engagements/acme: missing blob %d", runs)
	}
	folder := t.TempDir()
	out = filepath.Join(folder, "c.zip")
	err := cmdBackup([]string{"--data", dir, "--out", out}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "could not take a consistent backup while the server is writing; try again") {
		t.Fatalf("err %v", err)
	}
	// the cause of the last try is kept: a fault that never goes away shows
	if !strings.Contains(err.Error(), "missing blob 3") {
		t.Fatalf("the last error is lost: %v", err)
	}
	if runs != backupTries {
		t.Fatalf("verified %d times, want %d", runs, backupTries)
	}
	if ents, _ := os.ReadDir(folder); len(ents) != 0 {
		t.Fatalf("files left: %v", ents)
	}
}

// Every try that fails for one and the same reason is a fault of the data
// folder and not a write of the server: the message says the reason and does
// not ask for another run. The folder of the check has another name each time.
func TestBackupSaysOneReason(t *testing.T) {
	dir := dataWithFinding(t)
	defer func(v func(string, string) (backup.Report, error)) { verifyBackup = v }(verifyBackup)
	runs := 0
	verifyBackup = func(_, work string) (backup.Report, error) {
		runs++
		return backup.Report{}, fmt.Errorf("main repository: %s: missing blob", filepath.Join(work, fmt.Sprintf("yars-verify-%d0", runs), "data"))
	}
	err := cmdBackup([]string{"--data", dir, "--out", filepath.Join(t.TempDir(), "b.zip")}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "could not take a consistent backup: 3 tries failed for the same reason: main repository: ") ||
		!strings.HasSuffix(err.Error(), "data: missing blob") || strings.Contains(err.Error(), "server") || strings.Contains(err.Error(), "try again") {
		t.Errorf("a fault that stays: %v", err)
	}
	if runs != backupTries {
		t.Errorf("verified %d times, want %d", runs, backupTries)
	}
}

// A change of the server that comes between is no fault of the data folder,
// also when it is of the same kind in every try: one finding after the other is
// moved.
func TestBackupBesideManyMoves(t *testing.T) {
	dir := dataWithFinding(t)
	defer func(f func(io.Writer, string, *db.DB, backup.Locker, backup.Options) (int64, error)) { writeZip = f }(writeZip)
	writeZip = func(io.Writer, string, *db.DB, backup.Locker, backup.Options) (int64, error) {
		return 0, fmt.Errorf("a finding was moved while the backup was taken; %w", backup.ErrMeanwhile)
	}
	err := cmdBackup([]string{"--data", dir, "--out", filepath.Join(t.TempDir(), "b.zip")}, &bytes.Buffer{})
	if err == nil || err.Error() != "could not take a consistent backup while the server is writing; try again (last try: a finding was moved while the backup was taken; take the backup again)" {
		t.Errorf("err %v", err)
	}
}

// Files of a finding have the names their uploads had: also with HEAD, objects
// and refs among them the backup is taken, checked and restored.
func TestBackupTakesAnyAttachmentName(t *testing.T) {
	dir := dataWithFinding(t)
	r, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(r, config.Default(), openDB(t, dir))
	for _, n := range []string{"HEAD", "objects", "refs"} {
		if _, err := st.AddFile("acme", "F-001", n, strings.NewReader("a text\n"), gitrepo.Author{Name: "t", Email: "t@t"}); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(t.TempDir(), "b.zip")
	if err := cmdBackup([]string{"--data", dir, "--out", out}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if err := cmdRestore([]string{"--from", out, "--data", filepath.Join(t.TempDir(), "restored")}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
}

// yars backup keeps its work files beside --out, on the disk sized for
// backups, and leaves none there: a TMPDIR kept in memory and smaller than
// the data folder no longer fails it.
func TestBackupWorksBesideOut(t *testing.T) {
	dir := dataWithFinding(t)
	folder := t.TempDir()
	out := filepath.Join(folder, "b.zip")
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	if err := cmdBackup([]string{"--data", dir, "--out", out}, &bytes.Buffer{}); err != nil {
		t.Fatalf("yars backup with no usable TMPDIR: %v", err)
	}
	if ents, _ := os.ReadDir(folder); len(ents) != 1 || ents[0].Name() != "b.zip" {
		t.Fatalf("files beside --out: %v", ents)
	}
}

// A full disk is said as one and not tried again: it is no server writing
// meanwhile.
func TestBackupDiskFull(t *testing.T) {
	dir := dataWithFinding(t)
	defer func(v func(string, string) (backup.Report, error)) { verifyBackup = v }(verifyBackup)
	runs := 0
	verifyBackup = func(p, _ string) (backup.Report, error) {
		runs++
		return backup.Report{}, &os.PathError{Op: "write", Path: p, Err: syscall.ENOSPC}
	}
	folder := t.TempDir()
	err := cmdBackup([]string{"--data", dir, "--out", filepath.Join(folder, "b.zip")}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "not enough free space in "+folder) || strings.Contains(err.Error(), "while the server is writing") {
		t.Fatalf("err %v", err)
	}
	if runs != 1 {
		t.Fatalf("verified %d times", runs)
	}
	if ents, _ := os.ReadDir(folder); len(ents) != 0 {
		t.Fatalf("files left: %v", ents)
	}
}

// A copy that fails (a file it cannot read) is tried again like one that
// does not verify, and the reason is shown.
func TestBackupRetriesWriteErrors(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	dir := dataWithFinding(t)
	locked := filepath.Join(dir, ".yars", "unreadable.txt")
	if err := os.WriteFile(locked, []byte("x"), 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(locked, 0o600)
	defer func(v func(string, string) (backup.Report, error)) { verifyBackup = v }(verifyBackup)
	verifyBackup = func(string, string) (backup.Report, error) {
		t.Fatal("verified a backup that failed to write")
		return backup.Report{}, nil
	}
	folder := t.TempDir()
	err := cmdBackup([]string{"--data", dir, "--out", filepath.Join(folder, "b.zip")}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "could not take a consistent backup") || !strings.Contains(err.Error(), "permission denied") || strings.Contains(err.Error(), "server") {
		t.Fatalf("err %v", err)
	}
	if ents, _ := os.ReadDir(folder); len(ents) != 0 {
		t.Fatalf("files left: %v", ents)
	}
}

// A backup written into the data folder would copy itself, and the next one
// both: it is refused.
func TestBackupRefusesOutInsideData(t *testing.T) {
	dir := dataWithFinding(t)
	// a link elsewhere that leads into the data folder
	link := filepath.Join(t.TempDir(), "into-data")
	if err := os.Symlink(filepath.Join(dir, "engagements"), link); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{filepath.Join(dir, "b.zip"), filepath.Join(dir, "engagements", "acme", "b.zip"), filepath.Join(link, "b.zip")} {
		err := cmdBackup([]string{"--data", dir, "--out", out}, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), "is inside the data folder") {
			t.Fatalf("%s: err %v", out, err)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatalf("%s was written", out)
		}
	}
	// a folder beside it whose name starts with the data folder's is not inside
	sibling := dir + "2"
	if err := os.Mkdir(sibling, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sibling) })
	if err := cmdBackup([]string{"--data", dir, "--out", filepath.Join(sibling, "b.zip")}, &bytes.Buffer{}); err != nil {
		t.Fatalf("a sibling folder: %v", err)
	}
}

// Without hard links the file at --out is looked at again just before the
// rename: one that appeared meanwhile stays.
func TestBackupWithoutHardLinksKeepsNewOut(t *testing.T) {
	dir := dataWithFinding(t)
	defer func(v func(string, string) error) { linkFile = v }(linkFile)
	linkFile = func(old, new string) error {
		return &os.LinkError{Op: "link", Old: old, New: new, Err: syscall.EPERM}
	}
	defer func(v func(string, string) (backup.Report, error)) { verifyBackup = v }(verifyBackup)
	out := filepath.Join(t.TempDir(), "b.zip")
	verifyBackup = func(p, _ string) (backup.Report, error) {
		os.WriteFile(out, []byte("mine"), 0o600) // written while we verify
		return backup.Verify(p)
	}
	err := cmdBackup([]string{"--data", dir, "--out", out}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "exists already") {
		t.Fatalf("err %v", err)
	}
	if b, _ := os.ReadFile(out); string(b) != "mine" {
		t.Fatal("the file at --out was replaced")
	}
	if _, err := os.Stat(out + ".part"); !os.IsNotExist(err) {
		t.Fatal("the .part file is left behind")
	}
}

// Where the target has no hard links (FAT, many network mounts) the backup
// is renamed into place.
func TestBackupWithoutHardLinks(t *testing.T) {
	dir := dataWithFinding(t)
	defer func(v func(string, string) error) { linkFile = v }(linkFile)
	linkFile = func(old, new string) error {
		return &os.LinkError{Op: "link", Old: old, New: new, Err: syscall.EPERM}
	}
	out := filepath.Join(t.TempDir(), "b.zip")
	if err := cmdBackup([]string{"--data", dir, "--out", out}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if _, err := backup.Verify(out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(out + ".part"); !os.IsNotExist(err) {
		t.Fatal("the .part file is left behind")
	}
}

// Another backup writing the same file's .part is not disturbed, and a
// file that appears at --out meanwhile is not replaced.
func TestBackupLeavesOthersFiles(t *testing.T) {
	dir := dataWithFinding(t)
	out := filepath.Join(t.TempDir(), "b.zip")
	if err := os.WriteFile(out+".part", []byte("theirs"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := cmdBackup([]string{"--data", dir, "--out", out}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), out+".part exists") {
		t.Fatalf("err %v", err)
	}
	if b, _ := os.ReadFile(out + ".part"); string(b) != "theirs" {
		t.Fatal("the other .part was changed")
	}
	os.Remove(out + ".part")

	defer func(v func(string, string) (backup.Report, error)) { verifyBackup = v }(verifyBackup)
	verifyBackup = func(p, _ string) (backup.Report, error) {
		os.WriteFile(out, []byte("mine"), 0o600) // written while we verify
		return backup.Verify(p)
	}
	err = cmdBackup([]string{"--data", dir, "--out", out}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "exists already") {
		t.Fatalf("err %v", err)
	}
	if b, _ := os.ReadFile(out); string(b) != "mine" {
		t.Fatal("the file at --out was replaced")
	}
	if _, err := os.Stat(out + ".part"); !os.IsNotExist(err) {
		t.Fatal("the .part file is left behind")
	}
}

// names are the names in dir, "," between.
func names(t *testing.T, dir string) string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var ns []string
	for _, e := range ents {
		ns = append(ns, e.Name())
	}
	return strings.Join(ns, ",")
}

// --work: the database's copy and the unpacked check are in that folder, and
// beside --out there is the ZIP alone. After it the folder is empty.
func TestBackupWorkFolder(t *testing.T) {
	dir := dataWithFinding(t)
	work, folder := t.TempDir(), t.TempDir()
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	defer func(v func(io.Writer, string, *db.DB, backup.Locker, backup.Options) (int64, error)) { writeZip = v }(writeZip)
	wrote := 0
	writeZip = func(w io.Writer, dataDir string, d *db.DB, l backup.Locker, o backup.Options) (int64, error) {
		wrote++
		if o.TempDir != work || !o.WithKey {
			t.Errorf("written with %+v, want the folder %s and the key", o, work)
		}
		if ns := names(t, folder); ns != "b.zip.part" {
			t.Errorf("beside --out while it is written: %s", ns)
		}
		return backup.Write(w, dataDir, d, l, o)
	}
	defer func(v func(string, string) (backup.Report, error)) { verifyBackup = v }(verifyBackup)
	checked := 0
	verifyBackup = func(p, in string) (backup.Report, error) {
		checked++
		if in != work || p != filepath.Join(folder, "b.zip.part") {
			t.Errorf("%s checked in %s, want %s", p, in, work)
		}
		if ns := names(t, folder); ns != "b.zip.part" {
			t.Errorf("beside --out while it is checked: %s", ns)
		}
		return backup.VerifyIn(p, in)
	}
	out := filepath.Join(folder, "b.zip")
	if err := cmdBackup([]string{"--data", dir, "--key", "--work", work, "--out", out}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if wrote != 1 || checked != 1 {
		t.Errorf("written %d times, checked %d times", wrote, checked)
	}
	if ns := names(t, folder); ns != "b.zip" {
		t.Errorf("beside --out: %s", ns)
	}
	if ns := names(t, work); ns != "" {
		t.Errorf("left in the work folder: %s", ns)
	}
	// without --work both are beside --out
	folder = t.TempDir()
	work = folder
	if err := cmdBackup([]string{"--data", dir, "--key", "--out", filepath.Join(folder, "b.zip")}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
}

// --work must be a folder that is there, outside the data folder: a backup
// would hold its own working copies.
func TestBackupWorkRefused(t *testing.T) {
	dir := dataWithFinding(t)
	elsewhere := t.TempDir()
	file := filepath.Join(elsewhere, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(elsewhere, "into-data")
	if err := os.Symlink(filepath.Join(dir, "engagements"), link); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(elsewhere, "missing")
	before := names(t, dir)
	for work, want := range map[string]string{
		"":                                "--work is empty", // a variable that is not set
		missing:                           "--work " + missing + ": not a folder",
		file:                              "--work " + file + ": not a folder",
		dir:                               "is in the data folder",
		filepath.Join(dir, "engagements"): "is in the data folder",
		filepath.Join(dir, ".yars"):       "is in the data folder",
		link:                              "is in the data folder",
	} {
		folder := t.TempDir()
		err := cmdBackup([]string{"--data", dir, "--work", work, "--out", filepath.Join(folder, "b.zip")}, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err %v, want %s", work, err, want)
		}
		if ns := names(t, folder); ns != "" {
			t.Errorf("%s: written: %s", work, ns)
		}
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Errorf("the missing folder was made: %v", err)
	}
	if ns := names(t, dir); ns != before {
		t.Errorf("the data folder holds %s, before %s", ns, before)
	}
}

// The error of a full disk does not say which one: both folders are named.
func TestBackupWorkDiskFull(t *testing.T) {
	dir := dataWithFinding(t)
	defer func(v func(string, string) (backup.Report, error)) { verifyBackup = v }(verifyBackup)
	runs := 0
	verifyBackup = func(p, _ string) (backup.Report, error) {
		runs++
		return backup.Report{}, &os.PathError{Op: "write", Path: p, Err: syscall.ENOSPC}
	}
	work, folder := t.TempDir(), t.TempDir()
	err := cmdBackup([]string{"--data", dir, "--work", work, "--out", filepath.Join(folder, "b.zip")}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "not enough free space in "+folder+" or "+work) || !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("err %v", err)
	}
	if runs != 1 {
		t.Errorf("verified %d times", runs)
	}
	if ns := names(t, folder) + names(t, work); ns != "" {
		t.Errorf("files left: %s", ns)
	}
}

// The database's copy is the first thing written to the work folder, and
// SQLite says a full disk in its own way: it is said as one all the same, and
// not tried again.
func TestBackupDatabaseCopyDiskFull(t *testing.T) {
	dir := dataWithFinding(t)
	raw, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetMaxOpenConns(1) // the limit is the connection's
	if _, err := raw.Exec("PRAGMA max_page_count = 1"); err != nil {
		t.Fatal(err)
	}
	_, full := raw.Exec("CREATE TABLE t (x)")
	if full == nil {
		t.Fatal("a database of one page took a table")
	}
	defer func(v func(io.Writer, string, *db.DB, backup.Locker, backup.Options) (int64, error)) { writeZip = v }(writeZip)
	runs := 0
	writeZip = func(io.Writer, string, *db.DB, backup.Locker, backup.Options) (int64, error) {
		runs++
		return 0, fmt.Errorf("database: %w", full)
	}
	work, folder := t.TempDir(), t.TempDir()
	err = cmdBackup([]string{"--data", dir, "--work", work, "--out", filepath.Join(folder, "b.zip")}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "not enough free space in "+folder+" or "+work) {
		t.Fatalf("err %v", err)
	}
	if runs != 1 {
		t.Errorf("written %d times", runs)
	}
	if ns := names(t, folder) + names(t, work); ns != "" {
		t.Errorf("files left: %s", ns)
	}
}

// A check that fails leaves nothing, in the work folder and beside --out.
func TestBackupWorkEmptyAfterFailure(t *testing.T) {
	dir := dataWithFinding(t)
	// lost objects: every try is unpacked and refused
	if err := os.RemoveAll(filepath.Join(dir, "engagements", "acme", ".git", "objects")); err != nil {
		t.Fatal(err)
	}
	work, folder := t.TempDir(), t.TempDir()
	err := cmdBackup([]string{"--data", dir, "--work", work, "--out", filepath.Join(folder, "b.zip")}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "could not take a consistent backup") || !strings.Contains(err.Error(), "engagements/acme") || strings.Contains(err.Error(), "server") {
		t.Fatalf("err %v", err)
	}
	if ns := names(t, folder) + names(t, work); ns != "" {
		t.Errorf("files left: %s", ns)
	}
}

func TestRestoreCommandRoundTrip(t *testing.T) {
	dir := dataWithFinding(t)
	out := filepath.Join(t.TempDir(), "b.zip")
	if err := cmdBackup([]string{"--data", dir, "--out", out}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "restored")
	var log bytes.Buffer
	if err := cmdRestore([]string{"--from", out, "--data", dest}, &log); err != nil {
		t.Fatal(err)
	}
	if _, err := gitrepo.Open(dest); err != nil {
		t.Fatal(err)
	}
	openDB(t, dest)
	for _, want := range []string{"schema v", "1 engagement\n", "1 finding\n", "secret key: no\n", "point in time: yes\n",
		"stored AI and personal keys must be entered again; delete the webhooks and add them again (their secrets cannot be read)\n", "next: yars serve --data " + dest + "\n"} {
		if !strings.Contains(log.String(), want) {
			t.Fatalf("output lacks %q:\n%s", want, log.String())
		}
	}
}

// A restore of a 1.0 backup migrates its database, which 1.0 does not open
// then: the command shows both schemas. It says how many webhook deliveries
// it gave up, and nothing of them when there are none.
func TestRestoreCommandMigratedAndGivenUp(t *testing.T) {
	var log bytes.Buffer
	if err := cmdRestore([]string{"--from", filepath.Join("..", "..", "internal", "backup", "testdata", "backup-1.0.zip"), "--data", filepath.Join(t.TempDir(), "restored")}, &log); err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("schema v38, migrated to v%d\n", db.SchemaVersion); !strings.Contains(log.String(), want) || strings.Contains(log.String(), "deliver") {
		t.Errorf("output lacks %q or names deliveries:\n%s", want, log.String())
	}

	dir := dataWithFinding(t)
	d := openDB(t, dir)
	hook, err := d.AddWebhook(db.Webhook{URL: "https://hooks.example/a", Events: []string{store.EventCreated}, SecretEnc: "x", Enabled: true, AllEngs: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.EnqueueDelivery(hook, store.EventCreated, "{}", time.Now()); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "b.zip")
	if err := cmdBackup([]string{"--data", dir, "--out", out}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	log.Reset()
	if err := cmdRestore([]string{"--from", out, "--data", filepath.Join(t.TempDir(), "restored")}, &log); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{fmt.Sprintf("schema v%d\n", db.SchemaVersion), "webhooks: 1 waiting delivery given up\n"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, log.String())
		}
	}
}

// A backup an earlier yars wrote records no commits: it restores, and the
// command says that its files and its database may not be of one moment.
func TestRestoreCommandOldBackup(t *testing.T) {
	dir := dataWithFinding(t)
	out := filepath.Join(t.TempDir(), "b.zip")
	if err := cmdBackup([]string{"--data", dir, "--out", out}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	// the same backup without the entry that holds the commits
	zr, err := zip.OpenReader(out)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	old := filepath.Join(t.TempDir(), "old.zip")
	f, err := os.Create(old)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	dropped := 0
	for _, e := range zr.File {
		if e.Name == ".yars/backup.json" {
			dropped++
			continue
		}
		if err := zw.Copy(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil || dropped != 1 {
		t.Fatalf("copy: %v, %d entries dropped", err, dropped)
	}
	f.Close()
	dest := filepath.Join(t.TempDir(), "restored")
	var log bytes.Buffer
	if err := cmdRestore([]string{"--from", old, "--data", dest}, &log); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"1 engagement\n", "1 finding\n", "point in time: no (the backup records no commits)\n", "next: yars serve --data " + dest + "\n"} {
		if !strings.Contains(log.String(), want) {
			t.Fatalf("output lacks %q:\n%s", want, log.String())
		}
	}
}

// A backup whose check says a repository could not be reset to its recorded
// commit is not put in place: it is taken again.
func TestBackupRetriesNotPointInTime(t *testing.T) {
	dir := dataWithFinding(t)
	defer func(v func(string, string) (backup.Report, error)) { verifyBackup = v }(verifyBackup)
	runs := 0
	verifyBackup = func(p, _ string) (backup.Report, error) {
		runs++
		rep, err := backup.Verify(p)
		if runs < 3 {
			rep.PointInTime, rep.NotReset = false, "acme"
		}
		return rep, err
	}
	out := filepath.Join(t.TempDir(), "b.zip")
	if err := cmdBackup([]string{"--data", dir, "--out", out}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if runs != 3 {
		t.Fatalf("verified %d times", runs)
	}
	runs = 0
	verifyBackup = func(p, _ string) (backup.Report, error) {
		runs++
		rep, err := backup.Verify(p)
		rep.PointInTime, rep.NotReset = false, "acme"
		return rep, err
	}
	folder := t.TempDir()
	err := cmdBackup([]string{"--data", dir, "--out", filepath.Join(folder, "c.zip")}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "the backup is not point-in-time (not reset: acme)") {
		t.Fatalf("err %v", err)
	}
	if ents, _ := os.ReadDir(folder); len(ents) != 0 || runs != backupTries {
		t.Fatalf("files left: %v, verified %d times", ents, runs)
	}
}

// sealedBackup is a backup of dir encrypted to the key, as the age program
// makes it by hand.
func sealedBackup(t *testing.T, dir string, k seal.Identity) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "b.zip")
	if err := cmdBackup([]string{"--data", dir, "--out", out}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var enc bytes.Buffer
	w, err := seal.NewWriter(&enc, []seal.Recipient{k.Recipient()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "b.zip.age")
	if err := os.WriteFile(p, enc.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A backup encrypted to a key of yars keygen restores with that key's file,
// and says what a plain one says. A plain one restores with the flag too.
func TestRestoreCommandSealed(t *testing.T) {
	dir := dataWithFinding(t)
	key, k := keyFile(t)
	from := sealedBackup(t, dir, k)
	plain := filepath.Join(t.TempDir(), "plain.zip")
	if err := cmdBackup([]string{"--data", dir, "--out", plain}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{from, plain} {
		dest := filepath.Join(t.TempDir(), "restored")
		var log bytes.Buffer
		if err := cmdRestore([]string{"--from", p, "--backup-key", key, "--data", dest}, &log); err != nil {
			t.Fatal(err)
		}
		if _, err := gitrepo.Open(dest); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"schema v", "1 engagement\n", "1 finding\n", "point in time: yes\n", "next: yars serve --data " + dest + "\n"} {
			if !strings.Contains(log.String(), want) {
				t.Errorf("%s: output lacks %q:\n%s", p, want, log.String())
			}
		}
	}
}

func TestRestoreCommandSealedMessages(t *testing.T) {
	dir := dataWithFinding(t)
	key, k := keyFile(t)
	from := sealedBackup(t, dir, k)
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	file := func(name, text string) string {
		p := filepath.Join(folder, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	other, _ := keyFile(t)
	cut := file("cut.zip.age", string(b[:len(b)-1]))
	// one character of the key's part of the header, changed to another that
	// is valid there: age reads the file as one for another key
	const keyPart = "\n-> mlkem768x25519 "
	at := bytes.Index(b, []byte(keyPart))
	if at < 0 {
		t.Fatal("the header has no part for the key")
	}
	at += len(keyPart) + 100
	changed := bytes.Clone(b)
	changed[at] = 'A'
	if b[at] == 'A' {
		changed[at] = 'B'
	}
	header := file("header.zip.age", string(changed))
	first := file("first.zip.age", "x"+string(b[1:])) // no longer known as encrypted
	empty := file("empty.txt", "# nothing\n")
	large := file("large.txt", strings.Repeat("#\n", seal.MaxKeyFile/2+1))
	public := file("public.txt", k.Recipient().String()+"\n")
	missing := filepath.Join(folder, "missing.txt")
	for name, c := range map[string]struct {
		from string
		key  []string
		want string
	}{
		"no key":         {from, nil, "the backup is encrypted; give --backup-key"},
		"another key":    {from, []string{"--backup-key", other}, "no key in " + other + " opens this backup, or its header is damaged"},
		"cut":            {cut, []string{"--backup-key", key}, "the backup is cut short or changed"},
		"changed header": {header, []string{"--backup-key", key}, "no key in " + key + " opens this backup, or its header is damaged"},
		"changed start":  {first, []string{"--backup-key", key}, "zip: not a valid zip file"},
		"no key in it":   {from, []string{"--backup-key", empty}, empty + ": holds no backup key"},
		"too large":      {from, []string{"--backup-key", large}, large + ": larger than 64 KB"},
		"the public key": {from, []string{"--backup-key", public}, public + ": line 1: not a secret backup key"},
		"no file":        {from, []string{"--backup-key", missing}, "open " + missing + ": no such file or directory"},
		"empty":          {from, []string{"--backup-key", ""}, "--backup-key is empty: name the key file"},
		// the key file is read first
		"no backup": {missing, []string{"--backup-key", empty}, empty + ": holds no backup key"},
	} {
		dest := filepath.Join(t.TempDir(), "restored")
		var log bytes.Buffer
		err := cmdRestore(append([]string{"--from", c.from, "--data", dest}, c.key...), &log)
		if err == nil || err.Error() != c.want || log.Len() != 0 {
			t.Errorf("%s: err %v, output %q, want %s", name, err, log.String(), c.want)
		}
		if _, err := os.Stat(dest); !os.IsNotExist(err) {
			t.Errorf("%s: %s is there (%v)", name, dest, err)
		}
	}
}

func TestRestoreNeedsBothFlags(t *testing.T) {
	t.Setenv(dataEnv, t.TempDir())
	for _, args := range [][]string{
		{"--from", "b.zip"},
		{"--data", filepath.Join(t.TempDir(), "new")},
		{},
	} {
		if err := cmdRestore(args, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "usage: yars restore --from") {
			t.Fatalf("%v: err %v", args, err)
		}
	}
}
