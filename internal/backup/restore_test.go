package backup

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/seal"
	"github.com/abno525/yars/internal/store"
)

// backupFile writes a backup of dir to a file and returns its path.
func backupFile(t *testing.T, dir string, d *db.DB, l Locker) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "backup.zip")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Write(f, dir, d, l, Options{}); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

// handZip writes a ZIP whose entries are given by header; each regular
// file's body is its name.
func handZip(t *testing.T, hs ...*zip.FileHeader) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "hand.zip")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, h := range hs {
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if !h.Mode().IsDir() {
			fmt.Fprint(w, h.Name)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	return p
}

func fileHeader(name string, mode fs.FileMode) *zip.FileHeader {
	h := &zip.FileHeader{Name: name, Method: zip.Store}
	h.SetMode(mode)
	return h
}

func gone(t *testing.T, dir string) {
	t.Helper()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("%s exists after a refused restore (%v)", dir, err)
	}
}

type idTitle struct{ id, title string }

func listAll(t *testing.T, st *store.Store, engs ...string) []idTitle {
	t.Helper()
	var out []idTitle
	for _, e := range engs {
		refs, err := st.ListFindings(e)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range refs {
			out = append(out, idTitle{e + "/" + r.F.Meta.ID, r.F.Meta.Title})
		}
	}
	return out
}

func TestRestoreRoundTrip(t *testing.T) {
	dir, d, st := dataFolder(t, "acme", "beta")
	if _, err := st.CreateFinding("acme", "Stored XSS", alice); err != nil {
		t.Fatal(err)
	}
	if err := d.TxFor("acme", func(tx *db.Tx) error {
		return tx.AddMessage("acme", "F-001", chat.Message{ID: "m1", User: "bob", Text: "x"})
	}); err != nil {
		t.Fatal(err)
	}
	// a copy uploaded to an issue: the next send must know it as its own
	upload := db.SentFile{Name: "F-001-shot.png", SHA256: "ab", RemoteID: "10001"}
	if err := d.ExportFiles("jira", "T", "acme").Add("F-001", upload); err != nil {
		t.Fatal(err)
	}
	// the issue itself and its status
	if err := d.SetExportRemote(db.ExportRemote{Destination: "jira", Eng: "acme", Finding: "F-001", Target: "T", RemoteID: "PEN-1", URL: "https://jira.example/browse/PEN-1"}); err != nil {
		t.Fatal(err)
	}
	if ok, err := d.SetExportStatus(db.ExportRemote{Destination: "jira", Eng: "acme", Finding: "F-001", Target: "T", RemoteID: "PEN-1",
		Status: "Done", StatusCat: "done", StatusRead: "2026-12-24T10:00:00Z"}); err != nil || !ok {
		t.Fatal(ok, err)
	}
	sent, err := d.Trackers("acme", "F-001")
	if err != nil || len(sent) != 1 || sent[0].Status != "Done" {
		t.Fatal(sent, err)
	}
	type issued struct {
		data []byte
		rel  string
	}
	reports := map[string]issued{}
	for eng, ext := range map[string]string{"acme": ".pdf", "beta": ".docx"} {
		data, rel := issueReport(t, st, eng, ext, 5000)
		reports[eng] = issued{data, rel}
	}
	zipPath := backupFile(t, dir, d, st)
	dest := filepath.Join(t.TempDir(), "restored")
	rep, err := Restore(zipPath, dest)
	if err != nil {
		t.Fatal(err)
	}
	want := Report{Schema: db.SchemaVersion, Engagements: 2, Findings: 3, HasKey: false, PointInTime: true}
	if rep != want {
		t.Fatalf("report %+v, want %+v", rep, want)
	}
	r2, err := gitrepo.Open(dest)
	if err != nil {
		t.Fatal(err)
	}
	d2, err := db.Open(filepath.Join(dest, ".yars", "yars.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	st2 := store.New(r2, config.Default(), d2)
	got, orig := listAll(t, st2, "acme", "beta"), listAll(t, st, "acme", "beta")
	if fmt.Sprint(got) != fmt.Sprint(orig) || len(got) != 3 {
		t.Fatalf("findings %v, want %v", got, orig)
	}
	n1, _ := d.ChatCount()
	n2, _ := d2.ChatCount()
	if n1 != 1 || n2 != n1 {
		t.Fatalf("chat %d restored, %d before", n2, n1)
	}
	if l, err := d2.ExportFiles("jira", "T", "acme").List("F-001"); err != nil || len(l) != 1 || l[0] != upload {
		t.Errorf("uploads %+v %v", l, err)
	}
	if l, err := d2.Trackers("acme", "F-001"); err != nil || len(l) != 1 || l[0] != sent[0] {
		t.Errorf("the issue %+v %v, want %+v", l, err, sent)
	}
	// the issued reports, a PDF and a Word file: their rows and their very files
	for eng, r := range reports {
		was, _, err := st.IssueFile(eng, "0.1")
		if err != nil {
			t.Fatal(err)
		}
		if row, b, err := st2.IssueFile(eng, "0.1"); err != nil || row != was || !bytes.Equal(b, r.data) {
			t.Errorf("the issued report of %s: %+v, %d bytes, %v", eng, row, len(b), err)
		}
		if fi, err := os.Stat(filepath.Join(dest, r.rel)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("its file %s: %v %v", r.rel, fi, err)
		}
	}
}

// Evidence is there after a restore, for the service user alone. A backup
// without the bytes (a purge came while it was taken) restores too, and the
// pointer reads as purged.
func TestRestoreEvidenceRoundTrip(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	data, rel := attachPcap(t, st, "acme", 5000)
	whole := backupFile(t, dir, d, st)
	without := editZip(t, whole, func(name string, body []byte) ([]byte, bool) { return body, name != rel })
	for _, c := range []struct {
		name, zip string
		purged    bool
	}{{"whole", whole, false}, {"without the bytes", without, true}} {
		t.Run(c.name, func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), "restored")
			if rep, err := Restore(c.zip, dest); err != nil || !rep.PointInTime {
				t.Fatalf("%+v %v", rep, err)
			}
			r, err := gitrepo.Open(dest)
			if err != nil {
				t.Fatal(err)
			}
			st := store.New(r, config.Default(), nil)
			ref, err := st.Finding("acme", "F-001")
			if err != nil {
				t.Fatal(err)
			}
			as, err := st.AttachmentsOf(ref)
			if err != nil || len(as) != 1 || !as[0].Evidence || as[0].Purged != c.purged || as[0].Size != int64(len(data)) {
				t.Fatalf("attachments %+v %v", as, err)
			}
			if c.purged {
				return
			}
			p := filepath.Join(dest, rel)
			if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("the restored file: %v %v", fi, err)
			}
			if b, err := os.ReadFile(p); err != nil || !bytes.Equal(b, data) {
				t.Fatalf("%d bytes restored, %v", len(b), err)
			}
		})
	}
}

func TestRestoreRefusesNonEmpty(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	zipPath := backupFile(t, dir, d, st)
	dest := t.TempDir()
	if err := os.WriteFile(filepath.Join(dest, "keep.txt"), []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Restore(zipPath, dest)
	if err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("err %v", err)
	}
	ents, _ := os.ReadDir(dest)
	if len(ents) != 1 || ents[0].Name() != "keep.txt" {
		t.Fatalf("the folder changed: %v", ents)
	}
}

// Two restores into one new folder at the same moment: one has it, and the
// other fails and leaves it alone. The one that reports success has the whole
// folder. An encrypted backup writes there earlier than a plain one.
func TestRestoreTwiceAtOnce(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	k := newKey(t)
	zipPath := backupFile(t, dir, d, st)
	for name, p := range map[string]string{"plain": zipPath, "encrypted": sealFile(t, zipPath, k)} {
		t.Run(name, func(t *testing.T) {
			for range 15 {
				dest := filepath.Join(t.TempDir(), "new", "restored")
				var wg sync.WaitGroup
				errs := make([]error, 2)
				for i := range errs {
					wg.Go(func() { _, errs[i] = RestoreSealed(p, dest, []seal.Identity{k}) })
				}
				wg.Wait()
				if (errs[0] == nil) == (errs[1] == nil) {
					t.Fatalf("one of the two has to restore: %v; %v", errs[0], errs[1])
				}
				lost := errors.Join(errs...).Error()
				if !strings.Contains(lost, "another restore writes into it; restore into a new folder") && !strings.Contains(lost, "is not empty; restore into a new folder") {
					t.Fatalf("the second one: %v", lost)
				}
				var rep Report
				if err := check(dest, &rep); err != nil || countFindings(dest) != 1 || rep.Engagements != 1 {
					t.Fatalf("the folder of the first: %+v, %d findings, %v", rep, countFindings(dest), err)
				}
			}
		})
	}
}

// The folder is of the restore that made .yars in it. What is there of
// another one, or of a person, stays, and a folder that was there stays too.
func TestRestoreTarget(t *testing.T) {
	names := func(dir string) string {
		ents, _ := os.ReadDir(dir)
		var l []string
		for _, e := range ents {
			l = append(l, e.Name())
		}
		return strings.Join(l, " ")
	}
	dir := filepath.Join(t.TempDir(), "a", "restored")
	first, second := &target{dir: dir}, &target{dir: dir}
	if err := first.take(); err != nil {
		t.Fatal(err)
	}
	if err := first.take(); err != nil {
		t.Errorf("it is the first one's already: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := second.take(); err == nil || !strings.Contains(err.Error(), "another restore writes into it") {
		t.Errorf("the second one: %v", err)
	}
	if second.undo(); names(dir) != ".yars x" {
		t.Errorf("the second one left %q", names(dir))
	}
	first.undo()
	gone(t, dir)

	there := t.TempDir()
	third := &target{dir: there}
	if err := third.take(); err != nil {
		t.Fatal(err)
	}
	if third.undo(); names(there) != "" {
		t.Errorf("left in the folder: %q", names(there))
	}
	if _, err := os.Stat(there); err != nil {
		t.Errorf("a folder that was there: %v", err)
	}

	// a file that came after the first look at the folder
	if err := os.WriteFile(filepath.Join(there, "keep.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fourth := &target{dir: there}
	if err := fourth.take(); err == nil || !strings.Contains(err.Error(), "is not empty") {
		t.Errorf("a folder with a file: %v", err)
	}
	if fourth.undo(); names(there) != "keep.txt" {
		t.Errorf("left in the folder: %q", names(there))
	}
}

func TestRestoreRefusesZipSlip(t *testing.T) {
	ok := fileHeader(".yars/config.yaml", 0o644)
	for name, bad := range map[string]*zip.FileHeader{
		"dotdot":    fileHeader("../x", 0o644),
		"absolute":  fileHeader("/abs", 0o644),
		"backslash": fileHeader(`a\..\..\x`, 0o644),
		"symlink":   fileHeader("link", fs.ModeSymlink|0o777),
	} {
		t.Run(name, func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), "restored")
			_, err := Restore(handZip(t, ok, bad), dest)
			if err == nil || !strings.Contains(err.Error(), "not a plain file inside the data folder") {
				t.Fatalf("err %v", err)
			}
			gone(t, dest)
		})
	}
}

func TestRestoreRefusesNewerSchema(t *testing.T) {
	p := filepath.Join(t.TempDir(), "yars.db")
	d, err := db.Open(p)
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
	zp := filepath.Join(t.TempDir(), "newer.zip")
	f, _ := os.Create(zp)
	zw := zip.NewWriter(f)
	w, _ := zw.CreateHeader(fileHeader(".yars/yars.db", 0o600))
	w.Write(body)
	zw.Close()
	f.Close()

	dest := filepath.Join(t.TempDir(), "restored")
	_, err = Restore(zp, dest)
	if !errors.Is(err, ErrNewer) {
		t.Fatalf("err %v", err)
	}
	if !strings.Contains(err.Error(), "upgrade yars first") {
		t.Fatalf("the refusal does not say what to do: %v", err)
	}
	gone(t, dest)
}

func TestRestoreRemovesBrokenResult(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	// lose one object of the engagement's repository
	objs := filepath.Join(dir, "engagements", "acme", ".git", "objects")
	var victim string
	filepath.WalkDir(objs, func(p string, e fs.DirEntry, err error) error {
		if err == nil && victim == "" && !e.IsDir() && len(filepath.Base(filepath.Dir(p))) == 2 {
			victim = p
		}
		return nil
	})
	if victim == "" {
		t.Fatal("no loose object to remove")
	}
	if err := os.Remove(victim); err != nil {
		t.Fatal(err)
	}
	zipPath := backupFile(t, dir, d, st)
	dest := filepath.Join(t.TempDir(), "restored")
	_, err := Restore(zipPath, dest)
	if err == nil || !strings.Contains(err.Error(), "engagements/acme") {
		t.Fatalf("err %v", err)
	}
	gone(t, dest)
}

// A file a backup never holds (the database's side files, a migration
// snapshot, a git lock, half an upload or report) refuses the restore before
// anything is written: a WAL file could change the database after its schema
// was read.
func TestRestoreRefusesSkippedEntries(t *testing.T) {
	dbh := fileHeader(".yars/yars.db", 0o600)
	for _, name := range []string{".yars/yars.db-wal", ".yars/yars.db.before-v3", ".git/index.lock", ".yars/evidence/acme/.tmp-0011223344556677", ".yars/issued/acme/.1.0.pdf.yars-tmp"} {
		t.Run(name, func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), "restored")
			_, err := Restore(handZip(t, dbh, fileHeader(name, 0o600)), dest)
			if err == nil || !strings.Contains(err.Error(), name+": not part of a backup") {
				t.Fatalf("err %v", err)
			}
			gone(t, dest)
		})
	}
}

// Files in .yars/work are no reason to refuse a backup: an older YARS puts in
// what lies there (a push of its time, what a killed run left). They are not
// restored, whatever they are.
func TestRestoreDropsWork(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	good := backupFile(t, dir, d, st)
	for name, entries := range map[string][]*zip.FileHeader{
		"a file":                    {fileHeader(WorkDir+"/a", 0o644)},
		"a file in place of it":     {fileHeader(WorkDir, 0o644)},
		"folders":                   {fileHeader(WorkDir+"/", fs.ModeDir|0o755), fileHeader(WorkDir+"/x/", fs.ModeDir|0o755)},
		"a .git folder, no HEAD":    {fileHeader(WorkDir+"/x/.git/config", 0o644)},
		"a git folder outside .git": {fileHeader(WorkDir+"/x/HEAD", 0o644), fileHeader(WorkDir+"/x/objects/a", 0o644), fileHeader(WorkDir+"/x/refs/a", 0o644)},
		"a .GIT and a lock":         {fileHeader(WorkDir+"/x/.GIT/hooks/a", 0o755), fileHeader(WorkDir+"/x/.git/index.lock", 0o644)},
	} {
		t.Run(name, func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), "restored")
			rep, err := Restore(addEntries(t, good, entries...), dest)
			if want := (Report{Schema: db.SchemaVersion, Engagements: 1, Findings: 1, PointInTime: true}); err != nil || rep != want {
				t.Fatalf("%+v %v", rep, err)
			}
			if _, err := os.Lstat(filepath.Join(dest, filepath.FromSlash(WorkDir))); !os.IsNotExist(err) {
				t.Errorf("%s is there (%v)", WorkDir, err)
			}
		})
	}
	for _, bad := range []*zip.FileHeader{fileHeader(WorkDir+"/../../x", 0o644), fileHeader(WorkDir+"/link", fs.ModeSymlink|0o777)} {
		dest := filepath.Join(t.TempDir(), "restored")
		if _, err := Restore(addEntries(t, good, bad), dest); err == nil || !strings.Contains(err.Error(), "not a plain file inside the data folder") {
			t.Errorf("%s: %v", bad.Name, err)
		}
		gone(t, dest)
	}
}

// addEntries is a copy of the ZIP at p with entries more; each file's body is
// its name.
func addEntries(t *testing.T, p string, entries ...*zip.FileHeader) string {
	t.Helper()
	zr, err := zip.OpenReader(p)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for _, f := range zr.File {
		if err := zw.Copy(f); err != nil {
			t.Fatal(err)
		}
	}
	for _, h := range entries {
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if !h.Mode().IsDir() {
			fmt.Fprint(w, h.Name)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return tempFile(t, "added.zip", b.Bytes())
}

// The report gives the schema of the backup as written, before the restore
// migrates it.
func TestRestoreReportsBackupSchema(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	if _, err := d.Exec(fmt.Sprintf("PRAGMA user_version = %d", db.SchemaVersion-1)); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "restored")
	rep, err := Restore(backupFile(t, dir, d, st), dest)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Schema != db.SchemaVersion-1 {
		t.Fatalf("schema %d, want %d", rep.Schema, db.SchemaVersion-1)
	}
	if v, err := db.SchemaOf(filepath.Join(dest, ".yars", "yars.db")); err != nil || v != db.SchemaVersion {
		t.Fatalf("restored database at %d %v", v, err)
	}
}

// The database, the key, evidence and issued reports are unpacked private
// whatever mode the ZIP gives them.
func TestUnpackKeepsSecretsPrivate(t *testing.T) {
	const evidence, report = ".yars/evidence/acme/0a1b", ".yars/issued/acme/1.0.pdf"
	zp := handZip(t, fileHeader(".yars/yars.db", 0o644), fileHeader(".yars/secret.key", 0o644), fileHeader(evidence, 0o755), fileHeader(report, 0o755), fileHeader(".yars/rules/x.sh", 0o755))
	zr, err := zip.OpenReader(zp)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	dest := t.TempDir()
	if err := unpack(zr.File, dest); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".yars/yars.db", ".yars/secret.key", evidence, report} {
		fi, err := os.Stat(filepath.Join(dest, name))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v, want 0600", name, fi, err)
		}
	}
	// any other file keeps the ZIP's mode (the owner's bits survive any umask)
	if fi, err := os.Stat(filepath.Join(dest, ".yars/rules/x.sh")); err != nil || fi.Mode().Perm()&0o700 != 0o700 {
		t.Errorf("x.sh: %v %v, want the owner's rwx kept", fi, err)
	}
}

func TestVerify(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	rep, err := Verify(backupFile(t, dir, d, st))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Engagements != 1 || rep.Findings != 1 {
		t.Fatalf("report %+v", rep)
	}
}

// Verify unpacks beside the ZIP, on the disk sized for backups, never in
// TMPDIR: a /tmp kept in memory is often smaller than the data folder. It
// leaves nothing there.
func TestVerifyUnpacksBesideTheZip(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	zipPath := backupFile(t, dir, d, st)
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	rep, err := Verify(zipPath)
	if err != nil {
		t.Fatalf("Verify with no usable TMPDIR: %v", err)
	}
	if rep.Engagements != 1 || rep.Findings != 1 {
		t.Fatalf("report %+v", rep)
	}
	if ents, _ := os.ReadDir(filepath.Dir(zipPath)); len(ents) != 1 || ents[0].Name() != filepath.Base(zipPath) {
		t.Fatalf("left beside the ZIP: %v", ents)
	}
}

// VerifyIn unpacks in the folder it is given and nowhere else: not beside
// the ZIP, not in TMPDIR. It leaves nothing, whether the ZIP is good or not.
func TestVerifyIn(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	zipPath := backupFile(t, dir, d, st)
	// one that is refused after it was unpacked
	broken := editZip(t, zipPath, func(name string, body []byte) ([]byte, bool) {
		return body, !strings.HasPrefix(name, "engagements/acme/.git/objects/")
	})
	alone := func(t *testing.T, zipPath string) {
		t.Helper()
		if ents, _ := os.ReadDir(filepath.Dir(zipPath)); len(ents) != 1 || ents[0].Name() != filepath.Base(zipPath) {
			t.Errorf("left beside the ZIP: %v", ents)
		}
	}
	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := VerifyIn(zipPath, missing); !os.IsNotExist(err) {
		t.Errorf("a folder that is not there: %v", err)
	}
	gone(t, missing)
	alone(t, zipPath)

	work := t.TempDir()
	t.Setenv("TMPDIR", missing)
	if os.Geteuid() != 0 { // root writes anywhere
		if err := os.Chmod(filepath.Dir(zipPath), 0o500); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(filepath.Dir(zipPath), 0o700)
	}
	rep, err := VerifyIn(zipPath, work)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Engagements != 1 || rep.Findings != 1 || !rep.PointInTime {
		t.Errorf("report %+v", rep)
	}
	alone(t, zipPath)
	if _, err := VerifyIn(broken, work); err == nil || !strings.Contains(err.Error(), "engagements/acme") {
		t.Errorf("a broken ZIP: %v", err)
	}
	alone(t, broken)
	if ents, _ := os.ReadDir(work); len(ents) != 0 {
		t.Errorf("left in the folder: %v", ents)
	}
}

// filesUnder is every file under dir with its content, but the database, what
// is under skip and git's lock files: a commit starts git's maintenance, which
// holds one for a moment after it.
func filesUnder(t *testing.T, dir, skip string) map[string]string {
	t.Helper()
	m := map[string]string{}
	if err := filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == skip {
			return fs.SkipDir
		}
		if e.IsDir() || strings.HasPrefix(e.Name(), "yars.db") || strings.HasSuffix(e.Name(), ".lock") {
			return nil
		}
		b, err := os.ReadFile(p)
		m[p] = string(b)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return m
}

// The ZIP is checked in a folder inside a git repository, here the very data
// folder it is of, which moved on since. Where the unpacked .git is no
// repository, git looks in the folders above: the ZIP is refused all the
// same, and the repository around it is as it was, not reset to the commit
// the backup records.
func TestVerifyInsideARepository(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	whole := backupFile(t, dir, d, st)
	if err := st.CreateEngagement(store.Engagement{ID: "beta", Name: "BETA"}, alice); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("not committed"), 0o600); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(dir, ".yars", "checked")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	before := filesUnder(t, dir, work)
	without := func(prefix string) string {
		n := 0
		p := editZip(t, whole, func(name string, body []byte) ([]byte, bool) {
			if strings.HasPrefix(name, prefix) {
				n++
				return nil, false
			}
			return body, true
		})
		if n == 0 {
			t.Fatalf("the backup has no %s", prefix)
		}
		return p
	}
	head := headOf(t, filepath.Join(dir, "engagements", "acme"))
	for name, zipPath := range map[string]string{
		"no refs":    without(".git/refs/"),
		"no objects": without(".git/objects/"),
		"HEAD is no ref": editZip(t, whole, func(name string, body []byte) ([]byte, bool) {
			if name == ".git/HEAD" {
				return []byte("nothing\n"), true
			}
			return body, true
		}),
		"an engagement without refs":          without("engagements/acme/.git/refs/"),
		"an engagement's commit is not there": without("engagements/acme/.git/objects/" + head[:2] + "/" + head[2:]),
	} {
		t.Run(name, func(t *testing.T) {
			if rep, err := VerifyIn(zipPath, work); err == nil {
				t.Errorf("not refused: %+v", rep)
			}
			if ents, _ := os.ReadDir(work); len(ents) != 0 {
				t.Errorf("left in the folder: %v", ents)
			}
			after := filesUnder(t, dir, work)
			if len(after) != len(before) {
				t.Errorf("%d files in the repository around it, %d before", len(after), len(before))
			}
			for p, b := range before {
				if after[p] != b {
					t.Errorf("%s changed", p)
				}
			}
		})
	}
	// and a good one passes there
	if rep, err := VerifyIn(whole, work); err != nil || !rep.PointInTime || rep.Engagements != 1 {
		t.Errorf("the whole backup: %+v %v", rep, err)
	}
}

// Write takes its copy of the database in Options.TempDir when it is set.
func TestWriteTempDir(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	tmp := t.TempDir()
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	f, err := os.Create(filepath.Join(t.TempDir(), "b.zip"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := Write(f, dir, d, st, Options{TempDir: tmp}); err != nil {
		t.Fatalf("Write with no usable TMPDIR: %v", err)
	}
	if ents, _ := os.ReadDir(tmp); len(ents) != 0 {
		t.Fatalf("left in TempDir: %v", ents)
	}
}
