package backup

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/seal"
)

func newKey(t *testing.T) seal.Identity {
	t.Helper()
	k, err := seal.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// sealBytes is data encrypted to the keys.
func sealBytes(t *testing.T, data []byte, keys ...seal.Identity) []byte {
	t.Helper()
	var to []seal.Recipient
	for _, k := range keys {
		to = append(to, k.Recipient())
	}
	var b bytes.Buffer
	w, err := seal.NewWriter(&b, to)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// sealFile encrypts the file at p to the keys, into a new file.
func sealFile(t *testing.T, p string, keys ...seal.Identity) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return tempFile(t, "backup.zip.age", sealBytes(t, b, keys...))
}

func tempFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// relFiles is every file under dir but the database, by its path in dir, and
// the database's name when it is there.
func relFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	m := map[string]string{}
	for p, b := range filesUnder(t, dir, "") {
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			t.Fatal(err)
		}
		m[rel] = b
	}
	ents, _ := os.ReadDir(filepath.Join(dir, ".yars"))
	for _, e := range ents {
		m[".yars/"+e.Name()] += "" // yars.db and what lies beside it
	}
	return m
}

func TestRecipients(t *testing.T) {
	_, d, st := dataFolder(t)
	if to, err := Recipients(d); len(to) != 0 || err != nil {
		t.Errorf("unset: %d keys, %v", len(to), err)
	}
	a, b := newKey(t).Recipient().String(), newKey(t).Recipient().String()
	if err := st.SetBackupKeys([]string{a, "", b}, config.User{Username: "ann", IsAdmin: true}); err != nil {
		t.Fatal(err)
	}
	if to, err := Recipients(d); err != nil || len(to) != 2 || to[0].String() != a || to[1].String() != b {
		t.Errorf("two keys: %d, %v", len(to), err)
	}
	d.Close()
	if to, err := Recipients(d); err == nil || errors.Is(err, ErrKeysSetting) || to != nil {
		t.Errorf("a database that does not answer: %d keys, %v", len(to), err)
	}
}

// A setting that does not read is an error, never "no keys": the backup would
// be plain without a word.
func TestRecipientsBrokenSetting(t *testing.T) {
	_, d, _ := dataFolder(t)
	k := newKey(t)
	good := k.Recipient().String()
	for name, v := range map[string]string{
		"a word":                 "marker-of-the-row",
		"a good key and a bad":   good + "\nmarker-of-the-row",
		"a good key and a blank": good + "\n",
		"blank lines":            "\n\n",
		"a space":                " ",
		"a secret key":           k.Secret(),
	} {
		if err := d.SetSetting(db.BackupKeysKey, v); err != nil {
			t.Fatal(err)
		}
		to, err := Recipients(d)
		if !errors.Is(err, ErrKeysSetting) || to != nil {
			t.Errorf("%s: %d keys, %v", name, len(to), err)
			continue
		}
		if strings.Contains(err.Error(), "marker") || strings.Contains(err.Error(), "AGE-SECRET") {
			t.Errorf("%s: the row is in the error: %v", name, err)
		}
	}
}

// With keys, Write gives an encrypted file: any of the keys opens it, and the
// ZIP in it is the one of a plain backup.
func TestWriteSealed(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	attachPcap(t, st, "acme", 100<<10)
	a, b := newKey(t), newKey(t)
	var enc bytes.Buffer
	n, err := Write(&enc, dir, d, st, Options{Recipients: []seal.Recipient{a.Recipient(), b.Recipient()}})
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(enc.Len()) {
		t.Errorf("Write reported %d bytes, wrote %d", n, enc.Len())
	}
	if !seal.IsSealed(enc.Bytes()) {
		t.Errorf("the file begins %.30q", enc.Bytes())
	}
	plain := zipOf(t, dir, d, st, Options{})
	var want []string
	for _, f := range plain.File {
		want = append(want, f.Name)
	}
	for _, clear := range []string{"PK\x03\x04", "PK\x01\x02", "PK\x05\x06", "engagements/acme", "sql-injection", dbEntry} {
		if bytes.Contains(enc.Bytes(), []byte(clear)) {
			t.Errorf("%q is in the file", clear)
		}
	}
	for i, k := range []seal.Identity{a, b} {
		r, err := seal.NewReader(bytes.NewReader(enc.Bytes()), []seal.Identity{k})
		if err != nil {
			t.Fatalf("key %d: %v", i+1, err)
		}
		body, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("key %d: %v", i+1, err)
		}
		zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
		if err != nil {
			t.Fatalf("key %d: %v", i+1, err)
		}
		var got []string
		for _, f := range zr.File {
			got = append(got, f.Name)
		}
		if !slices.Equal(got, want) {
			t.Errorf("key %d: entries %v, want %v", i+1, got, want)
		}
	}
	if rep, err := RestoreSealed(tempFile(t, "b.zip.age", enc.Bytes()), filepath.Join(t.TempDir(), "restored"), []seal.Identity{b}); err != nil || rep.Findings != 1 || !rep.PointInTime {
		t.Errorf("restored: %+v %v", rep, err)
	}
	// a key that is none
	var none bytes.Buffer
	if _, err := Write(&none, dir, d, st, Options{Recipients: []seal.Recipient{{}}}); err == nil || none.Len() != 0 {
		t.Errorf("an empty key: %v, %d bytes written", err, none.Len())
	}
}

// room is a disk with room for that many bytes.
type room struct{ left int }

func (r *room) Write(p []byte) (int, error) {
	if len(p) > r.left {
		return 0, syscall.ENOSPC
	}
	r.left -= len(p)
	return len(p), nil
}

// The last piece is written when the encryption ends: an error then is one of
// Write, or a file that never opens would pass for a backup.
func TestWriteSealedCloseFails(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	o := Options{Recipients: []seal.Recipient{newKey(t).Recipient()}}
	n, err := Write(io.Discard, dir, d, st, o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Write(&room{int(n) - 1}, dir, d, st, o); !errors.Is(err, syscall.ENOSPC) {
		t.Errorf("a disk full at the last byte: %v", err)
	}
	if got, err := Write(&room{int(n)}, dir, d, st, o); err != nil || got != n {
		t.Errorf("a disk with just enough room: %d of %d bytes, %v", got, n, err)
	}
}

// An encrypted backup restores to what the plain one restores to, whatever
// its name is and wherever the right key is in the list.
func TestRestoreSealed(t *testing.T) {
	dir, d, st := dataFolder(t, "acme", "beta")
	attachPcap(t, st, "acme", 5000)
	plainZip := backupFile(t, dir, d, st)
	dest := filepath.Join(t.TempDir(), "plain")
	want, err := Restore(plainZip, dest)
	if err != nil {
		t.Fatal(err)
	}
	files := relFiles(t, dest)
	mine, other := newKey(t), newKey(t)
	body, err := os.ReadFile(sealFile(t, plainZip, other, mine))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"b.zip.age", "x.zip", "backup"} {
		dest := filepath.Join(t.TempDir(), "restored")
		rep, err := RestoreSealed(tempFile(t, name, body), dest, []seal.Identity{newKey(t), mine})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if rep != want || rep.Engagements != 2 || !rep.PointInTime {
			t.Errorf("%s: report %+v, want %+v", name, rep, want)
		}
		got := relFiles(t, dest)
		if len(got) != len(files) {
			t.Errorf("%s: %d files, want %d", name, len(got), len(files))
		}
		for p, b := range files {
			if g, ok := got[p]; !ok || g != b {
				t.Errorf("%s: %s is there: %v, and differs", name, p, ok)
			}
		}
		if got := listAll(t, openRestored(t, dest), "acme", "beta"); len(got) != 2 {
			t.Errorf("%s: findings %v", name, got)
		}
	}
	// a plain ZIP under the name of an encrypted one
	b, err := os.ReadFile(plainZip)
	if err != nil {
		t.Fatal(err)
	}
	if rep, err := RestoreSealed(tempFile(t, "plain.zip.age", b), filepath.Join(t.TempDir(), "restored"), nil); err != nil || rep != want {
		t.Errorf("a plain ZIP named .age: %+v %v", rep, err)
	}
}

// Without the right key nothing is made, not even the folder.
func TestRestoreSealedRefused(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	p := sealFile(t, backupFile(t, dir, d, st), newKey(t))
	dest := filepath.Join(t.TempDir(), "restored")
	if _, err := RestoreSealed(p, dest, nil); !errors.Is(err, ErrEncrypted) {
		t.Errorf("no key: %v", err)
	}
	gone(t, dest)
	if _, err := Restore(p, dest); !errors.Is(err, ErrEncrypted) {
		t.Errorf("Restore: %v", err)
	}
	gone(t, dest)
	if _, err := RestoreSealed(p, dest, []seal.Identity{newKey(t), newKey(t)}); !errors.Is(err, ErrNoKey) {
		t.Errorf("other keys: %v", err)
	}
	gone(t, dest)
	if _, err := Verify(p); !errors.Is(err, ErrEncrypted) {
		t.Errorf("Verify: %v", err)
	}
	if ents, _ := os.ReadDir(filepath.Dir(p)); len(ents) != 1 {
		t.Errorf("left beside the file: %v", ents)
	}
	// a folder that is not empty is refused first, and stays
	full := t.TempDir()
	if err := os.WriteFile(filepath.Join(full, "keep.txt"), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreSealed(p, full, nil); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Errorf("a folder in use: %v", err)
	}
	if ents, _ := os.ReadDir(full); len(ents) != 1 {
		t.Errorf("the folder changed: %v", ents)
	}
}

// bothWays runs a restore that has to fail into a folder that is not there
// and into an empty one: the first is gone after it, the second empty.
func bothWays(t *testing.T, p string, keys []seal.Identity, check func(error)) {
	t.Helper()
	parent := t.TempDir()
	dest := filepath.Join(parent, "restored")
	_, err := RestoreSealed(p, dest, keys)
	check(err)
	gone(t, dest)
	if ents, _ := os.ReadDir(parent); len(ents) != 0 {
		t.Errorf("left beside the folder: %v", ents)
	}
	empty := t.TempDir()
	_, err = RestoreSealed(p, empty, keys)
	check(err)
	if ents, err := os.ReadDir(empty); err != nil || len(ents) != 0 {
		t.Errorf("left in the folder: %v %v", ents, err)
	}
}

// A file cut short or changed does not restore, however late the fault is,
// and leaves nothing.
func TestRestoreSealedDamaged(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	attachPcap(t, st, "acme", 300<<10) // several pieces of the format
	k := newKey(t)
	whole, err := os.ReadFile(sealFile(t, backupFile(t, dir, d, st), k))
	if err != nil {
		t.Fatal(err)
	}
	if len(whole) < 200<<10 {
		t.Fatalf("the backup has %d bytes only", len(whole))
	}
	changed := bytes.Clone(whole)
	changed[len(changed)-20] ^= 1
	for name, b := range map[string][]byte{
		"cut at the end":       whole[:len(whole)-1],
		"cut in the middle":    whole[:len(whole)/2],
		"cut in the header":    whole[:100],
		"one byte changed":     changed,
		"a byte after the end": append(bytes.Clone(whole), 0),
	} {
		t.Run(name, func(t *testing.T) {
			bothWays(t, tempFile(t, "b.zip.age", b), []seal.Identity{k}, func(err error) {
				if !errors.Is(err, seal.ErrDamaged) {
					t.Errorf("err %v", err)
				}
			})
		})
	}
}

// newerZip is a ZIP with a database a newer YARS wrote.
func newerZip(t *testing.T) string {
	t.Helper()
	d, err := db.Open(filepath.Join(t.TempDir(), "yars.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(fmt.Sprintf("PRAGMA user_version = %d", db.SchemaVersion+1)); err != nil {
		t.Fatal(err)
	}
	snap := filepath.Join(t.TempDir(), "snap.db")
	if err := d.Snapshot(snap); err != nil {
		t.Fatal(err)
	}
	d.Close()
	body, err := os.ReadFile(snap)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w, err := zw.CreateHeader(fileHeader(dbEntry, 0o600))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return tempFile(t, "newer.zip", b.Bytes())
}

// What is refused in a plain ZIP is refused in an encrypted one, and the
// folder made for it is gone.
func TestRestoreSealedRefusedInside(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	broken := editZip(t, backupFile(t, dir, d, st), func(name string, body []byte) ([]byte, bool) {
		return body, !strings.HasPrefix(name, "engagements/acme/.git/objects/")
	})
	k := newKey(t)
	for name, c := range map[string]struct {
		zip  string
		want string
		is   error
	}{
		"a newer schema":       {newerZip(t), "upgrade yars first", ErrNewer},
		"a path outside":       {handZip(t, fileHeader(dbEntry, 0o600), fileHeader("../x", 0o644)), "not a plain file inside the data folder", nil},
		"a skipped entry":      {handZip(t, fileHeader(dbEntry, 0o600), fileHeader(".yars/yars.db-wal", 0o600)), "not part of a backup", nil},
		"no backup":            {handZip(t, fileHeader("readme.txt", 0o644)), "it is not a YARS backup", nil},
		"no ZIP":               {tempFile(t, "notes.txt", []byte("hello")), "", zip.ErrFormat},
		"nothing":              {tempFile(t, "empty", nil), "", zip.ErrFormat},
		"a broken database":    {handZip(t, fileHeader(dbEntry, 0o600)), dbEntry, nil},
		"a broken repository":  {broken, "engagements/acme", nil},
		"encrypted once again": {sealFile(t, broken, k), "", zip.ErrFormat},
	} {
		t.Run(name, func(t *testing.T) {
			bothWays(t, sealFile(t, c.zip, k), []seal.Identity{k}, func(err error) {
				if err == nil || !strings.Contains(err.Error(), c.want) || c.is != nil && !errors.Is(err, c.is) {
					t.Errorf("err %v", err)
				}
			})
		})
	}
}

// The clear text is in the new folder alone, not in TMPDIR, and nothing of
// the work is left there.
func TestRestoreSealedLeavesNoPlain(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	k := newKey(t)
	p := sealFile(t, backupFile(t, dir, d, st), k)
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	dest := filepath.Join(t.TempDir(), "restored")
	if _, err := RestoreSealed(p, dest, []seal.Identity{k}); err != nil {
		t.Fatal(err)
	}
	if err := filepath.WalkDir(dest, func(p string, e fs.DirEntry, err error) error {
		if strings.Contains(e.Name(), "yars-restore") {
			t.Errorf("left: %s", p)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(filepath.Dir(p)); len(ents) != 1 {
		t.Errorf("left beside the backup: %v", ents)
	}
}

// While it is restored the decrypted ZIP has no name in the folder, so a
// killed restore leaves none. Where it keeps one, close removes it.
func TestDecryptedZipHasNoName(t *testing.T) {
	dir := t.TempDir()
	c, err := decrypt(strings.NewReader("clear text"), dir)
	if err != nil {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 && runtime.GOOS != "windows" {
		t.Errorf("in the folder: %v", ents)
	}
	b := make([]byte, 20)
	if n, _ := c.f.ReadAt(b, 0); string(b[:n]) != "clear text" || c.size != int64(n) {
		t.Errorf("read %q, size %d", b[:n], c.size)
	}
	if err := c.close(); err != nil {
		t.Error(err)
	}
	p := filepath.Join(dir, "kept")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := (&clearFile{f: f, name: p}).close(); err != nil {
		t.Error(err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Errorf("left: %v", ents)
	}
}

// The folder above the new one can be root's: nothing is written there.
func TestRestoreSealedParentNotWritable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	dir, d, st := dataFolder(t, "acme")
	k := newKey(t)
	p := sealFile(t, backupFile(t, dir, d, st), k)
	parent := t.TempDir()
	dest := filepath.Join(parent, "restored")
	if err := os.Mkdir(dest, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(parent, 0o700)
	if rep, err := RestoreSealed(p, dest, []seal.Identity{k}); err != nil || rep.Findings != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
}

// A plain backup, of today and of 1.0, restores with a key given too, and
// that of 1.0 when it is encrypted.
func TestRestorePlainWithKey(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	k := []seal.Identity{newKey(t)}
	rep, err := RestoreSealed(backupFile(t, dir, d, st), filepath.Join(t.TempDir(), "restored"), k)
	if want := (Report{Schema: db.SchemaVersion, Engagements: 1, Findings: 1, PointInTime: true}); err != nil || rep != want {
		t.Errorf("a plain backup: %+v %v", rep, err)
	}
	old := filepath.Join("testdata", "backup-1.0.zip")
	want := Report{Schema: 38, Engagements: 1, Findings: 3, PointInTime: true}
	for name, p := range map[string]string{"plain": old, "encrypted": sealFile(t, old, k[0])} {
		if rep, err := RestoreSealed(p, filepath.Join(t.TempDir(), "restored"), k); err != nil || rep != want {
			t.Errorf("a backup of 1.0, %s: %+v %v", name, rep, err)
		}
	}
}
