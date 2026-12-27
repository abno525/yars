//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/testgit"
)

// busyAddr is an address a start cannot listen on: a start that gets as far
// as its listener ends there with an error, so a test never serves.
func busyAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

// leftover writes a finding folder no commit holds into acme, as a server
// leaves it between a write and its commit.
func leftover(t *testing.T, dir string) string {
	t.Helper()
	left := filepath.Join(dir, "engagements", "acme", "findings", "F-009-in-flight", "finding.md")
	if err := os.MkdirAll(filepath.Dir(left), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(left, []byte("---\nid: F-009\ntitle: In flight\nauthor: alice\n---\n\n## Description\n\nx\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return left
}

// While a server holds the data folder's lock, a second yars serve stops
// with one error before anything is read or written: the first server's
// uncommitted file stays, its tracked edit is not reset, its journal row is
// neither replayed nor removed, and nothing is repaired.
func TestServeRefusedWhileAnotherServes(t *testing.T) {
	r, _, _, _ := stoppedEdit(t)
	dir := r.Dir
	release, err := lockData(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	left := leftover(t, dir)
	// a tracked file the first server has checked out and not yet committed
	edited := "# in flight\n"
	if err := os.WriteFile(config.ConfigPath(dir), []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}

	err = cmdServe([]string{"--data", dir, "--addr", busyAddr(t)})
	if err == nil || err.Error() != "another yars serve runs on this data folder ("+dir+")" {
		t.Fatalf("a second start: %v", err)
	}
	if _, err := os.Stat(left); err != nil {
		t.Fatalf("the first server's file was removed: %v", err)
	}
	if b, _ := os.ReadFile(config.ConfigPath(dir)); string(b) != edited {
		t.Fatalf("the second start reset the work tree: %q", b)
	}
	d := openDB(t, dir)
	if rows, err := d.Intents(); err != nil || len(rows) != 1 {
		t.Fatalf("journal %+v %v", rows, err)
	}
	if l, _, _ := d.AuditQuery(db.AuditFilter{Action: "system.repair", Limit: 5}); len(l) != 0 {
		t.Fatalf("audit %+v", l)
	}
}

// A lock whose holder is gone is no lock: after the holder's file is closed
// (a server that was killed) the next start goes on, and the lock file is
// still there. When that start ends, its own lock is gone too.
func TestServeStartsAfterLockHolderGone(t *testing.T) {
	r, _, _, _ := stoppedEdit(t)
	dir := r.Dir
	release, err := lockData(dir)
	if err != nil {
		t.Fatal(err)
	}
	release()
	left := leftover(t, dir)

	err = cmdServe([]string{"--data", dir, "--addr", busyAddr(t)})
	if err == nil || strings.Contains(err.Error(), "another yars serve") || !strings.Contains(err.Error(), "listen") {
		t.Fatalf("a start after the holder is gone: %v", err)
	}
	// the start got as far as its listener: the folder was made ready
	if _, err := os.Stat(left); !os.IsNotExist(err) {
		t.Fatal("the uncommitted folder is still there")
	}
	if rows, err := openDB(t, dir).Intents(); err != nil || len(rows) != 0 {
		t.Fatalf("journal %+v %v", rows, err)
	}
	if fi, err := os.Stat(dataLockPath(dir)); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("the lock file: %v %v", fi, err)
	}
	again, err := lockData(dir)
	if err != nil {
		t.Fatalf("the failed start kept the lock: %v", err)
	}
	again()
}

// The lock is on the file, not on the path: a start through a link to the
// data folder is refused while a server runs on the folder itself.
func TestServeLockThroughLink(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := initData(dir); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skipf("no links here: %v", err)
	}
	release, err := lockData(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	err = cmdServe([]string{"--data", link, "--addr", busyAddr(t)})
	if err == nil || !strings.HasPrefix(err.Error(), "another yars serve runs on this data folder (") {
		t.Fatalf("a start through a link: %v", err)
	}
}

// A folder without .yars is locked too: yars serve starts on a data folder
// whose .yars was removed by hand (its last commit holds config.yaml) and
// the reset puts .yars back a few steps on, so a start that took no lock
// there would run its whole life without one. The lock makes .yars (for the
// service account alone) and is held from then on: a second lock is refused.
func TestLockDataOnFolderWithoutYars(t *testing.T) {
	dir := t.TempDir()
	release, err := lockData(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	// what the first server's start does next (dataDB)
	if err := os.MkdirAll(filepath.Join(dir, ".yars"), 0o700); err != nil {
		t.Fatal(err)
	}
	second, err := lockData(dir)
	if err == nil {
		second()
		t.Fatal("a second lock was given on a folder that had no .yars at the first")
	}
	if err.Error() != "another yars serve runs on this data folder ("+dir+")" {
		t.Fatalf("the second lock: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(dir, ".yars")); err != nil || !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf(".yars: %v %v", fi, err)
	}
}

// A second yars serve on a data folder whose .yars was removed by hand,
// while the first start is still on its way (or runs without a status
// socket), is refused as on any data folder: before the work tree is reset
// (config.yaml stays gone) and before a database is made.
func TestServeRefusedOnFolderWithoutYars(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := initData(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(dir, ".yars")); err != nil {
		t.Fatal(err)
	}
	release, err := lockData(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	err = cmdServe([]string{"--data", dir, "--addr", busyAddr(t)})
	if err == nil || err.Error() != "another yars serve runs on this data folder ("+dir+")" {
		t.Fatalf("a second start: %v", err)
	}
	if _, err := os.Stat(config.ConfigPath(dir)); !os.IsNotExist(err) {
		t.Fatalf("the refused start reset the work tree: %v", err)
	}
	if _, err := os.Stat(db.Path(dir)); !os.IsNotExist(err) {
		t.Fatalf("the refused start made a database: %v", err)
	}
}

// While a server of an earlier schema holds the folder, no command brings its
// database up to date: each stops, says what to do and changes nothing.
func TestCommandsLeaveServersSchema(t *testing.T) {
	dir := checkData(t)
	olderSchema(t, dir)
	release, err := lockData(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	before := tree(t, dir)
	for _, args := range [][]string{
		{"users", "--data", dir},
		{"useradd", "--data", dir, "--role", "director", "ann"},
		{"disable", "--data", dir, "ann"},
		{"token", "list", "--data", dir},
		{"token", "add", "--data", dir, "ann"},
		{"backup", "--data", dir, "--out", filepath.Join(t.TempDir(), "b.zip")},
		{"lint", "--data", dir},
		{"export", "--data", dir, "--exporter", "confluence", "--out", filepath.Join(t.TempDir(), "f.html"), "acme"},
		{"migrate", "--data", dir},
	} {
		code, out, errOut := yars(t, "password-1\n", args...)
		want := fmt.Sprintf("yars: a server runs on %s with an older database (schema %d, this yars writes %d): ", dir, db.SchemaVersion-1, db.SchemaVersion)
		if code == 0 || !strings.Contains(errOut, want) {
			t.Errorf("%s: exit %d, want %q\n%s%s", args[0], code, want, out, errOut)
		}
	}
	if after := tree(t, dir); after != before {
		t.Errorf("the folder changed:\n%s", treeDiff(before, after))
	}
	if v, err := db.SchemaOf(db.Path(dir)); err != nil || v != db.SchemaVersion-1 {
		t.Errorf("the database has schema %d (%v)", v, err)
	}
}

// A database whose schema does not read may be an older one: beside a server a
// command stops with the reason, and leaves it as it is.
func TestCommandLeavesUnreadSchema(t *testing.T) {
	dir := checkData(t)
	olderSchema(t, dir)
	defer func(f func(string) (*db.DB, error)) { openReadOnly = f }(openReadOnly)
	openReadOnly = func(p string) (*db.DB, error) { // opened, and then nothing reads
		d, err := db.OpenReadOnly(p)
		if err == nil {
			d.Close()
		}
		return d, err
	}
	release, err := lockData(dir)
	if err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := yars(t, "", "users", "--data", dir); code == 0 || !strings.Contains(errOut, db.Path(dir)+": ") || !strings.Contains(errOut, "database is closed") {
		t.Errorf("exit %d\n%s%s", code, out, errOut)
	}
	if v, err := db.SchemaOf(db.Path(dir)); err != nil || v != db.SchemaVersion-1 {
		t.Errorf("the database has schema %d (%v)", v, err)
	}
	release()
	// without a server the open itself says what is wrong, here nothing
	if code, out, errOut := yars(t, "", "users", "--data", dir); code != 0 {
		t.Errorf("without a server: exit %d\n%s%s", code, out, errOut)
	}
}

// Without a server the same command brings the database up to date and keeps
// the copy of it, as before.
func TestCommandMigratesWithoutServer(t *testing.T) {
	dir := checkData(t)
	olderSchema(t, dir)
	if code, out, errOut := yars(t, "", "users", "--data", dir); code != 0 {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	if v, err := db.SchemaOf(db.Path(dir)); err != nil || v != db.SchemaVersion {
		t.Errorf("the database has schema %d (%v)", v, err)
	}
	if _, err := os.Stat(fmt.Sprintf("%s.before-v%d", db.Path(dir), db.SchemaVersion-1)); err != nil {
		t.Error(err)
	}
	// the lock is free again, for the next start
	release, err := lockData(dir)
	if err != nil {
		t.Fatal(err)
	}
	release()
}

// A server without its status socket still runs: it is starting or stopping, or
// it could not open the socket. yars status says so, and makes no file.
func TestStatusOfServerWithoutSocket(t *testing.T) {
	dir := checkData(t)
	before := tree(t, dir)
	if code, out, errOut := yars(t, "", "status", "--data", dir); code != 1 || out != "" || errOut != "yars: no server is running on "+dir+"\n" {
		t.Errorf("without a server: exit %d %q %q", code, out, errOut)
	}
	if after := tree(t, dir); after != before {
		t.Errorf("the folder changed:\n%s", treeDiff(before, after))
	}
	release, err := lockData(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := "yars: a server runs on " + dir + " without its status socket: it is starting or stopping, or its log says why the socket is not opened\n"
	if code, out, errOut := yars(t, "", "status", "--data", dir); code != 1 || out != "" || errOut != want {
		t.Errorf("with a server: exit %d %q %q", code, out, errOut)
	}
	release()
	// the lock file stays, and is no sign of a server
	if _, _, errOut := yars(t, "", "status", "--data", dir); errOut != "yars: no server is running on "+dir+"\n" {
		t.Errorf("after the server: %q", errOut)
	}
}

// A start waits while a command brings the database up to date: that is no
// other server.
func TestLockDataWaitsForCommand(t *testing.T) {
	dir := checkData(t)
	done, err := shareData(dir)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan error, 1)
	go func() {
		release, err := lockData(dir)
		if err == nil {
			release()
		}
		started <- err
	}()
	select {
	case err := <-started:
		t.Fatalf("the start did not wait: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	done()
	if err := <-started; err != nil {
		t.Fatal(err)
	}
}

// A command that does not come to its end holds the start: after a while the
// start says on stderr what it waits for, once.
func TestLockDataSaysItsWait(t *testing.T) {
	dir := checkData(t)
	log, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	defer func(f *os.File, d time.Duration) { os.Stderr, lockSilence = f, d }(os.Stderr, lockSilence)
	os.Stderr, lockSilence = log, 10*time.Millisecond
	done, err := shareData(dir)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(300*time.Millisecond, done)
	release, err := lockData(dir)
	if err != nil {
		t.Fatal(err)
	}
	release()
	b, err := os.ReadFile(log.Name())
	if want := `level=WARN msg="start: waiting for a yars command that brings the database up to date"`; err != nil || strings.Count(string(b), "\n") != 1 || !strings.Contains(string(b), want) {
		t.Errorf("stderr %q %v, want one line %s", b, err, want)
	}
}

// The lock is for a second server only. The commands that write beside a
// running server keep working while it holds the lock, the lock file is no
// change in the main repository, and a backup leaves it out.
func TestCommandsBesideLockedServer(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := cmdInit([]string{dir}); err != nil {
		t.Fatal(err)
	}
	release, err := lockData(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	var out bytes.Buffer
	for _, name := range []string{"ann", "bob"} {
		if err := cmdUseradd([]string{"--data", dir, "--role", "director", "--admin", name}, strings.NewReader("password-1\n"), &out); err != nil {
			t.Fatalf("useradd %s: %v", name, err)
		}
	}
	if err := cmdAdmin([]string{"--data", dir, "bob", "off"}, &out); err != nil {
		t.Fatalf("admin: %v", err)
	}
	if err := cmdDisabled(true, []string{"--data", dir, "bob"}, &out); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if code, err := cmdToken([]string{"add", "--data", dir, "ann"}, &out); err != nil || code != 0 {
		t.Fatalf("token add: %d %v", code, err)
	}
	zip := filepath.Join(t.TempDir(), "b.zip")
	if err := cmdBackup([]string{"--data", dir, "--out", zip}, &out); err != nil {
		t.Fatalf("backup: %v", err)
	}
	if err := cmdUserdel([]string{"--data", dir, "bob"}, &out); err != nil {
		t.Fatalf("userdel: %v", err)
	}
	restored := filepath.Join(t.TempDir(), "restored")
	if err := cmdRestore([]string{"--from", zip, "--data", restored}, &out); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if _, err := os.Lstat(dataLockPath(restored)); !os.IsNotExist(err) {
		t.Fatalf("the backup holds the lock file: %v", err)
	}
	if st := testgit.Run(t, dir, "status", "--porcelain"); st != "" {
		t.Fatalf("git status with the lock file:\n%s", st)
	}
}
