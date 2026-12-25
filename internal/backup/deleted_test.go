package backup

import (
	"bytes"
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

var dora = config.User{Username: "dora", Role: "director"}

// archivedFolder is dataFolder with acme and beta, where acme has evidence,
// an issued report and a contact and is archived.
func archivedFolder(t *testing.T) (string, *db.DB, *store.Store) {
	t.Helper()
	dir, d, st := dataFolder(t, "acme", "beta")
	attachPcap(t, st, "acme", 5000)
	attachPcap(t, st, "beta", 5000)
	issueReport(t, st, "acme", ".pdf", 100)
	if err := st.UpdateContacts("acme", []db.Contact{{Name: "Zoe"}}, store.ContactList.Hash(nil), dora); err != nil {
		t.Fatal(err)
	}
	if err := st.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	if err := st.SyncPointers(); err != nil {
		t.Fatal(err)
	}
	return dir, d, st
}

func deleteAcme(t *testing.T, st *store.Store) {
	t.Helper()
	m, err := st.EngMeta("acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteEngagement("acme", m.ArchivedAt, func() (config.User, error) { return dora, nil }); err != nil {
		t.Fatal(err)
	}
}

const deletedWhile = "engagements/acme: deleted while the backup was taken; take the backup again"

// A backup never holds the rows of an engagement without its files: one that
// is deleted while the backup is taken makes it fail, and the next one is
// whole without it.
func TestBackupWhileAnEngagementIsDeleted(t *testing.T) {
	for name, at := range map[string]string{
		"before its own copy":                   "acme",
		"after its copy, before its evidence's": "beta",
	} {
		t.Run(name, func(t *testing.T) {
			dir, d, st := archivedFolder(t)
			l := &hookLocker{Locker: st, before: func(id string) {
				if id == at {
					deleteAcme(t, st)
				}
			}}
			var buf bytes.Buffer
			if _, err := Write(&buf, dir, d, l, Options{}); err == nil || err.Error() != deletedWhile {
				t.Fatalf("err %v", err)
			}
			p := backupFile(t, dir, d, st)
			editZip(t, p, func(name string, _ []byte) ([]byte, bool) {
				if strings.Contains(name, "acme") {
					t.Errorf("the backup holds %s", name)
				}
				return nil, false
			})
			dest := filepath.Join(t.TempDir(), "restored")
			if rep, err := Restore(p, dest); err != nil || !rep.PointInTime || rep.Engagements != 1 {
				t.Fatalf("report %+v %v", rep, err)
			}
			if gone, err := openRestored(t, dest).IDDeleted("acme"); err != nil || !gone {
				t.Errorf("the record is not in the copy: %v %v", gone, err)
			}
		})
	}
}

// Without locks (yars backup) a folder can go in the middle of its copy.
func TestBackupWhileAFolderMovesAway(t *testing.T) {
	dir, d, st := archivedFolder(t)
	w := writerFunc(func(p []byte) (int, error) {
		if st != nil && bytes.Contains(p, []byte("engagements/acme/")) {
			s := st
			st = nil
			deleteAcme(t, s)
		}
		return len(p), nil
	})
	if _, err := Write(w, dir, d, nil, Options{}); err == nil || err.Error() != deletedWhile {
		t.Fatalf("err %v", err)
	}
	if st != nil {
		t.Fatal("nothing was deleted")
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// The folder of a deletion that is not finished is no part of a backup. One
// that the database does not know of would leave its rows without files.
func TestBackupLeavesOutAFolderAside(t *testing.T) {
	dir, d, st := archivedFolder(t)
	from, to := filepath.Join(dir, "engagements", "acme"), filepath.Join(dir, "engagements", store.DeletedPrefix+"acme")
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := Write(&buf, dir, d, st, Options{}); err == nil || err.Error() != deletedWhile {
		t.Fatalf("without a record: %v", err)
	}
	if err := d.DeleteEngagement(db.DeletedEngagement{Eng: "acme", Type: "pentest", DeletedBy: "dora"}, ""); err != nil {
		t.Fatal(err)
	}
	p := backupFile(t, dir, d, st)
	editZip(t, p, func(name string, _ []byte) ([]byte, bool) {
		if strings.HasPrefix(name, "engagements/") && strings.Contains(name, "acme") {
			t.Errorf("the backup holds %s", name)
		}
		return nil, false
	})
	// its evidence and its issued report may be in the ZIP: the first start of
	// the restored folder removes them
	dest := filepath.Join(t.TempDir(), "restored")
	if _, err := Restore(p, dest); err != nil {
		t.Fatal(err)
	}
	finished(t, dest)
}

// finished runs what a start does to the deletions in the restored folder and
// checks that nothing of acme is left.
func finished(t *testing.T, dest string) {
	t.Helper()
	st := openRestored(t, dest)
	st.FinishDeletes()
	for _, p := range []string{"engagements/acme", ".yars/evidence/acme", ".yars/issued/acme"} {
		if _, err := os.Lstat(filepath.Join(dest, filepath.FromSlash(p))); !os.IsNotExist(err) {
			t.Errorf("%s is there: %v", p, err)
		}
	}
	r, err := gitrepo.Open(dest)
	if err != nil {
		t.Fatal(err)
	}
	if links, err := r.Gitlinks("HEAD", "engagements"); err != nil || links["acme"] != "" || links["beta"] == "" {
		t.Errorf("main names %v %v", links, err)
	}
	head := headOf(t, dest)
	if err := st.SyncPointers(); err != nil {
		t.Fatal(err)
	}
	if headOf(t, dest) != head {
		t.Error("the sync made a commit")
	}
}

// The main commit of a backup is read before its database: it can name an
// engagement that the database says is deleted.
func TestRestoredMainNamesADeletedOne(t *testing.T) {
	dir, d, st := archivedFolder(t)
	before := headOf(t, dir)
	deleteAcme(t, st)
	src := withMeta(t, backupFile(t, dir, d, st), `{"version":1,"main":"`+before+`","engagements":{"beta":"`+headOf(t, filepath.Join(dir, "engagements", "beta"))+`"}}`)
	dest := filepath.Join(t.TempDir(), "restored")
	if rep, err := Restore(src, dest); err != nil || !rep.PointInTime {
		t.Fatalf("report %+v %v", rep, err)
	}
	if headOf(t, dest) != before {
		t.Fatal("main is not at the commit before the deletion")
	}
	finished(t, dest)
}

// Somebody restores an old backup to look at an engagement that the retention
// deleted since: the first start does not delete it again at once.
func TestRestoreHoldsTheRetention(t *testing.T) {
	dir, d, st := archivedFolder(t)
	year := time.Now().AddDate(-1, 0, 0).UTC().Format(time.RFC3339)
	if err := d.SetRetention(db.Retention{ArchiveDays: 30}); err != nil {
		t.Fatal(err)
	}
	if err := d.SetSetting(db.RetainArchiveFromKey, year); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec("UPDATE engagement_meta SET archived_at = ? WHERE eng = 'acme'", year); err != nil {
		t.Fatal(err)
	}
	p := backupFile(t, dir, d, st)
	dest := filepath.Join(t.TempDir(), "restored")
	before := time.Now().UTC().Truncate(time.Second)
	if _, err := Restore(p, dest); err != nil {
		t.Fatal(err)
	}
	after := time.Now().UTC()
	st2 := openRestored(t, dest)
	if n := st2.DeleteDue(after, func() bool { return false }); n != 0 {
		t.Errorf("%d deleted", n)
	}
	dates, err := st2.DeleteDates()
	if on := dates["acme"]; err != nil || len(dates) != 1 || on.Before(before.AddDate(0, 0, 7)) || on.After(after.AddDate(0, 0, 7)) {
		t.Errorf("dates %v %v", dates, err)
	}
	// the server itself has no new grace: there it goes
	if n := st.DeleteDue(after, func() bool { return false }); n != 1 {
		t.Errorf("%d deleted on the server itself", n)
	}
}

// A backup from before the deletion brings the engagement back whole.
func TestOlderBackupBringsItBack(t *testing.T) {
	dir, d, st := archivedFolder(t)
	p := backupFile(t, dir, d, st)
	deleteAcme(t, st)
	dest := filepath.Join(t.TempDir(), "restored")
	if _, err := Restore(p, dest); err != nil {
		t.Fatal(err)
	}
	st2 := openRestored(t, dest)
	st2.FinishDeletes()
	if m, err := st2.EngMeta("acme"); err != nil || !m.Archived {
		t.Errorf("not archived: %+v %v", m, err)
	}
	if got := listAll(t, st2, "acme"); len(got) != 1 {
		t.Errorf("findings %v", got)
	}
	refs, err := st2.ListFindings("acme")
	if err != nil || len(refs) != 1 {
		t.Fatal(err)
	}
	if f, _, err := st2.OpenEvidence("acme", refs[0].Dir, "cap.pcap", dora); err != nil {
		t.Errorf("the evidence: %v", err)
	} else {
		f.Close()
	}
	if _, _, err := st2.IssueFile("acme", "0.1"); err != nil {
		t.Errorf("the issued report: %v", err)
	}
	if cs, err := st2.DB().Contacts("acme"); err != nil || len(cs) != 1 {
		t.Errorf("contacts %v %v", cs, err)
	}
	if gone, err := st2.IDDeleted("acme"); err != nil || gone {
		t.Errorf("a record: %v %v", gone, err)
	}
}
