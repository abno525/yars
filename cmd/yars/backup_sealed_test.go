package main

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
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

// encryptTo saves the keys of backups as an admin does on the website.
func encryptTo(t *testing.T, dir string, keys ...seal.Identity) {
	t.Helper()
	r, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	var public []string
	for _, k := range keys {
		public = append(public, k.Recipient().String())
	}
	if err := store.New(r, config.Default(), openDB(t, dir)).SetBackupKeys(public, config.User{Username: "ann", IsAdmin: true}); err != nil {
		t.Fatal(err)
	}
}

// swapSeam replaces a seam for the test.
func swapSeam[T any](t *testing.T, seam *T, v T) {
	t.Helper()
	was := *seam
	*seam = v
	t.Cleanup(func() { *seam = was })
}

// workOf is the work folder of the data folder dir.
func workOf(dir string) string { return filepath.Join(dir, filepath.FromSlash(backup.WorkDir)) }

// noPlain fails for anything of a backup in clear text in folder: a ZIP, a
// database, an unpacked folder.
func noPlain(t *testing.T, when, folder string) {
	t.Helper()
	if err := filepath.WalkDir(folder, func(p string, e fs.DirEntry, err error) error {
		if err != nil || p == folder {
			return err
		}
		if e.IsDir() {
			t.Errorf("%s: a folder beside --out: %s", when, p)
			return nil
		}
		b, err := os.ReadFile(p)
		if bytes.HasPrefix(b, []byte("PK")) || bytes.HasPrefix(b, []byte("SQLite format 3")) || len(b) > 0 && !seal.IsSealed(b) {
			t.Errorf("%s: clear text beside --out: %s begins %.20q", when, p, b)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// With keys set yars backup writes an encrypted file, whatever its name is:
// each key opens it. The size said is that of the file.
func TestBackupSealed(t *testing.T) {
	dir := dataWithFinding(t)
	key1, k1 := keyFile(t)
	key2, k2 := keyFile(t)
	for _, c := range []struct {
		keys  []seal.Identity
		files []string
		says  string
	}{
		{[]seal.Identity{k1}, []string{key1}, "encrypted to 1 key, 1 engagement, 1 finding)\n"},
		{[]seal.Identity{k1, k2}, []string{key1, key2}, "encrypted to 2 keys, 1 engagement, 1 finding)\n"},
	} {
		encryptTo(t, dir, c.keys...)
		out := filepath.Join(t.TempDir(), "b.zip")
		var log bytes.Buffer
		if err := cmdBackup([]string{"--data", dir, "--key", "--out", out}, &log); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(out)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%v %v", fi, err)
		}
		if want := "wrote " + out + " (" + byteSize(fi.Size()) + ", " + c.says; log.String() != want {
			t.Errorf("output %q, want %q", log.String(), want)
		}
		noPlain(t, "at the end", filepath.Dir(out))
		if ns := names(t, filepath.Dir(out)); ns != "b.zip" {
			t.Errorf("beside --out: %s", ns)
		}
		l, _ := openDB(t, dir).AuditLog(1)
		if want := "with key · " + byteSize(fi.Size()) + " · encrypted"; len(l) != 1 || l[0].Actor != "cli" || l[0].Action != "backup" || l[0].Detail != want {
			t.Errorf("audit %+v, want %s", l, want)
		}
		for _, key := range c.files {
			dest := filepath.Join(t.TempDir(), "restored")
			var said bytes.Buffer
			if err := cmdRestore([]string{"--from", out, "--backup-key", key, "--data", dest}, &said); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"1 engagement\n", "1 finding\n", "secret key: yes\n", "point in time: yes\n"} {
				if !strings.Contains(said.String(), want) {
					t.Errorf("restore lacks %q:\n%s", want, said.String())
				}
			}
			// the restored server encrypts to the same keys
			if to, err := backup.Recipients(openDB(t, dest)); err != nil || len(to) != len(c.keys) {
				t.Errorf("%d keys after the restore, %v", len(to), err)
			}
		}
	}
}

// Nothing in clear text is on the backup disk at any time: not while the
// backup is written, checked and put in place, not when one of them fails.
func TestBackupSealedNoPlainBesideOut(t *testing.T) {
	dir := dataWithFinding(t)
	_, k := keyFile(t)
	encryptTo(t, dir, k)
	broken := errors.New("broken by the test")
	for _, withWork := range []bool{false, true} {
		for _, fails := range []string{"", "write", "check", "link"} {
			t.Run(map[bool]string{false: "own folder", true: "--work"}[withWork]+" "+fails, func(t *testing.T) {
				folder, work := t.TempDir(), workOf(dir)
				t.Setenv("TMPDIR", filepath.Join(folder, "missing"))
				args := []string{"--data", dir, "--out", filepath.Join(folder, "b.zip.age")}
				if withWork {
					work = t.TempDir()
					args = append(args, "--work", work)
				}
				seen := map[string]int{}
				in := func(p, seam string) { // p is in a folder of this run's own, in the work folder
					t.Helper()
					seen[seam]++
					rel, err := filepath.Rel(work, p)
					if err != nil || !strings.HasPrefix(rel, "yars-backup-") {
						t.Errorf("%s: works in %s, want a folder in %s", seam, p, work)
					}
					if fi, err := os.Stat(filepath.Join(work, strings.Split(rel, string(filepath.Separator))[0])); err != nil || fi.Mode().Perm() != 0o700 {
						t.Errorf("%s: the run's folder %v %v", seam, fi, err)
					}
				}
				swapSeam(t, &writeZip, func(w io.Writer, dataDir string, d *db.DB, l backup.Locker, o backup.Options) (int64, error) {
					in(o.TempDir, "write")
					if len(o.Recipients) != 0 {
						t.Error("the ZIP that is checked is encrypted")
					}
					n, err := backup.Write(w, dataDir, d, l, o)
					noPlain(t, "after it is written", folder)
					if fails == "write" {
						err = broken
					}
					return n, err
				})
				swapSeam(t, &verifyBackup, func(p, dir string) (backup.Report, error) {
					in(p, "check")
					in(dir, "check")
					rep, err := backup.VerifyIn(p, dir)
					noPlain(t, "after the check", folder)
					if fails == "check" {
						err = broken
					}
					return rep, err
				})
				swapSeam(t, &linkFile, func(from, to string) error {
					seen["link"]++
					noPlain(t, "before it is put in place", folder)
					if b, _ := os.ReadFile(from); !seal.IsSealed(b) {
						t.Errorf("put in place: a file that begins %.20q", b)
					}
					if fails == "link" {
						os.WriteFile(to, b0, 0o600) // somebody else's, meanwhile
					}
					return os.Link(from, to)
				})
				err := cmdBackup(args, &bytes.Buffer{})
				if (err != nil) != (fails != "") {
					t.Fatalf("err %v", err)
				}
				want := map[string]map[string]int{
					"":      {"write": 1, "check": 2, "link": 1},
					"write": {"write": backupTries},
					"check": {"write": backupTries, "check": 2 * backupTries},
					"link":  {"write": 1, "check": 2, "link": 1},
				}[fails]
				for _, s := range []string{"write", "check", "link"} {
					if seen[s] != want[s] {
						t.Errorf("%s: seen %d times, want %d", s, seen[s], want[s])
					}
				}
				noPlain(t, "at the end", folder)
				if ns, want := names(t, folder), map[bool]string{true: "b.zip.age"}[fails == "" || fails == "link"]; ns != want {
					t.Errorf("beside --out: %q, want %q", ns, want)
				}
				if ns := names(t, work); ns != "" {
					t.Errorf("left in the work folder: %s", ns)
				}
			})
		}
	}
}

// b0 is an encrypted file of somebody else.
var b0 = []byte("age-encryption.org/v1\nmine")

// The run's folder is gone after every end, and the next run clears what
// killed ones left: after two days, since a younger one may still run.
func TestBackupSealedWorkGone(t *testing.T) {
	dir := dataWithFinding(t)
	_, k := keyFile(t)
	encryptTo(t, dir, k)
	work := workOf(dir)
	ago := func(name string, d time.Duration) {
		t.Helper()
		p := filepath.Join(work, name)
		if err := os.MkdirAll(filepath.Join(p, "yars-verify-1", "data"), 0o700); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(-d)
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
	const day = 24 * time.Hour
	ago("yars-backup-old", 3*day)
	ago("yars-backup-young", time.Hour)
	ago("yars-backup-47h", 47*time.Hour)
	ago("mine", 30*day)
	const left = "mine,yars-backup-47h,yars-backup-young"
	run := func(name, wantErr string, args ...string) {
		t.Helper()
		folder := t.TempDir()
		out := filepath.Join(folder, "b.zip.age")
		err := cmdBackup(append([]string{"--data", dir, "--out", out}, args...), &bytes.Buffer{})
		if wantErr == "" && err != nil || wantErr != "" && (err == nil || !strings.Contains(err.Error(), wantErr)) {
			t.Errorf("%s: err %v", name, err)
		}
		if ns := names(t, work); ns != left {
			t.Errorf("%s: in the work folder: %s", name, ns)
		}
		if _, err := os.Stat(out + ".part"); !os.IsNotExist(err) {
			t.Errorf("%s: the .part file is left behind", name)
		}
	}
	run("success", "")

	swapSeam(t, &verifyBackup, func(p, _ string) (backup.Report, error) {
		return backup.Report{}, errors.New("engagements/acme: missing blob")
	})
	run("a failed check", "missing blob")
	verifyBackup = func(p, _ string) (backup.Report, error) {
		return backup.Report{}, &os.PathError{Op: "write", Path: p, Err: syscall.ENOSPC}
	}
	run("a full disk", "not enough free space in ")
	verifyBackup = backup.VerifyIn
	swapSeam(t, &linkFile, func(from, to string) error { return os.ErrExist })
	run("a file at --out", "exists already")
	linkFile = os.Link

	// in a folder given with --work nothing but the run's own is removed
	other := t.TempDir()
	theirs := filepath.Join(other, "yars-backup-old")
	if err := os.Mkdir(theirs, 0o700); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-9 * day)
	if err := os.Chtimes(theirs, at, at); err != nil {
		t.Fatal(err)
	}
	run("--work", "", "--work", other)
	if ns := names(t, other); ns != "yars-backup-old" {
		t.Errorf("in the folder of --work: %s", ns)
	}

	// keys taken out after a killed run: its folder does not stay for good
	encryptTo(t, dir)
	ago("yars-backup-old", 3*day)
	run("plain", "")
}

// The error of a full disk names both folders.
func TestBackupSealedDiskFull(t *testing.T) {
	dir := dataWithFinding(t)
	_, k := keyFile(t)
	encryptTo(t, dir, k)
	runs := 0
	swapSeam(t, &verifyBackup, func(p, _ string) (backup.Report, error) {
		runs++
		return backup.Report{}, &os.PathError{Op: "write", Path: p, Err: syscall.ENOSPC}
	})
	folder := t.TempDir()
	err := cmdBackup([]string{"--data", dir, "--out", filepath.Join(folder, "b.zip.age")}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "not enough free space in "+folder+" or "+workOf(dir)+":") || !errors.Is(err, syscall.ENOSPC) || runs != 1 {
		t.Errorf("%d runs, err %v", runs, err)
	}
}

// The .part is the claim on the name: it is made before the long work, and
// one of another run stops this one at once.
func TestBackupSealedPartFirst(t *testing.T) {
	dir := dataWithFinding(t)
	_, k := keyFile(t)
	encryptTo(t, dir, k)
	out := filepath.Join(t.TempDir(), "b.zip.age")
	wrote := 0
	swapSeam(t, &writeZip, func(w io.Writer, dataDir string, d *db.DB, l backup.Locker, o backup.Options) (int64, error) {
		wrote++
		if fi, err := os.Stat(out + ".part"); err != nil || fi.Size() != 0 || fi.Mode().Perm() != 0o600 {
			t.Errorf("the .part while the ZIP is written: %v %v", fi, err)
		}
		return backup.Write(w, dataDir, d, l, o)
	})
	if err := os.WriteFile(out+".part", []byte("theirs"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := cmdBackup([]string{"--data", dir, "--out", out}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), out+".part exists: another yars backup is writing it") || wrote != 0 {
		t.Errorf("written %d times, err %v", wrote, err)
	}
	if b, _ := os.ReadFile(out + ".part"); string(b) != "theirs" {
		t.Errorf("the other .part holds %q", b)
	}
	if err := os.Remove(out + ".part"); err != nil {
		t.Fatal(err)
	}
	if err := cmdBackup([]string{"--data", dir, "--out", out}, &bytes.Buffer{}); err != nil || wrote != 1 {
		t.Errorf("written %d times, err %v", wrote, err)
	}
}

// A backup that does not verify is taken again, and only the good one is
// encrypted and in the audit log. A try's ZIP is gone before the next begins.
func TestBackupSealedInconsistent(t *testing.T) {
	dir := dataWithFinding(t)
	key, k := keyFile(t)
	encryptTo(t, dir, k)
	runs := 0
	swapSeam(t, &writeZip, func(w io.Writer, dataDir string, d *db.DB, l backup.Locker, o backup.Options) (int64, error) {
		if fi, err := os.Stat(filepath.Join(o.TempDir, "backup.zip")); err != nil || fi.Size() != 0 || names(t, o.TempDir) != "backup.zip" {
			t.Errorf("try %d begins with %s", runs+1, names(t, o.TempDir))
		}
		return backup.Write(w, dataDir, d, l, o)
	})
	swapSeam(t, &verifyBackup, func(p, in string) (backup.Report, error) {
		runs++
		rep, err := backup.VerifyIn(p, in)
		switch runs {
		case 1:
			err = errors.New("engagements/acme: missing blob")
		case 2:
			rep.PointInTime, rep.NotReset = false, "acme"
		}
		return rep, err
	})
	out := filepath.Join(t.TempDir(), "b.zip.age")
	if err := cmdBackup([]string{"--data", dir, "--out", out}, &bytes.Buffer{}); err != nil || runs != 3 {
		t.Fatalf("%d checks, err %v", runs, err)
	}
	if err := cmdRestore([]string{"--from", out, "--backup-key", key, "--data", filepath.Join(t.TempDir(), "restored")}, &bytes.Buffer{}); err != nil {
		t.Error(err)
	}
	if _, n, err := openDB(t, dir).AuditQuery(db.AuditFilter{Action: "backup"}); n != 1 || err != nil {
		t.Errorf("%d audit rows, %v", n, err)
	}
}

// The data folder and --out may be relative, as in a shell in that folder.
func TestBackupSealedRelative(t *testing.T) {
	dir := dataWithFinding(t)
	key, k := keyFile(t)
	encryptTo(t, dir, k)
	out := t.TempDir()
	t.Chdir(dir)
	rel, err := filepath.Rel(dir, filepath.Join(out, "b.zip.age"))
	if err != nil {
		t.Fatal(err)
	}
	if err := cmdBackup([]string{"--data", ".", "--out", rel}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if err := cmdRestore([]string{"--from", rel, "--backup-key", key, "--data", filepath.Join(t.TempDir(), "restored")}, &bytes.Buffer{}); err != nil {
		t.Error(err)
	}
	if ns := names(t, workOf(dir)); ns != "" {
		t.Errorf("left in the work folder: %s", ns)
	}
}

// Keys that do not read stop the backup: it is never plain by accident.
func TestBackupBrokenKeysFails(t *testing.T) {
	dir := dataWithFinding(t)
	d := openDB(t, dir)
	for _, row := range []string{"nonsense", "\n"} {
		if err := d.SetSetting(db.BackupKeysKey, row); err != nil {
			t.Fatal(err)
		}
		folder := t.TempDir()
		err := cmdBackup([]string{"--data", dir, "--out", filepath.Join(folder, "b.zip")}, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), "the backup keys do not read; save them again on Admin › System") {
			t.Errorf("%q: err %v", row, err)
		}
		if ns := names(t, folder); ns != "" {
			t.Errorf("%q: written: %s", row, ns)
		}
	}
}

// Without keys a backup is as before: a ZIP, and no work folder.
func TestBackupPlainUnchanged(t *testing.T) {
	dir := dataWithFinding(t)
	out := filepath.Join(t.TempDir(), "b.zip")
	var log bytes.Buffer
	if err := cmdBackup([]string{"--data", dir, "--out", out}, &log); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if want := "wrote " + out + " (" + byteSize(fi.Size()) + ", 1 engagement, 1 finding)\n"; log.String() != want {
		t.Errorf("output %q, want %q", log.String(), want)
	}
	if rep, err := backup.Verify(out); err != nil || rep.Findings != 1 {
		t.Errorf("%+v %v", rep, err)
	}
	if _, err := os.Lstat(workOf(dir)); !os.IsNotExist(err) {
		t.Errorf("%s was made (%v)", backup.WorkDir, err)
	}
	if l, _ := openDB(t, dir).AuditLog(1); len(l) != 1 || l[0].Detail != "without key · "+byteSize(fi.Size())+" · plain" {
		t.Errorf("audit %+v", l)
	}
}
