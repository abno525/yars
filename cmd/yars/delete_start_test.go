package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

const (
	deletionFinished = "a deletion that a stop cut off is finished"
	deletionUndone   = "a deletion that a stop cut off before it deleted anything is undone"
)

// archivedData is madeData whose engagement acme holds a finding with
// evidence and an issued report, and is archived. The database is closed.
func archivedData(t *testing.T) *gitrepo.Repo {
	t.Helper()
	r := madeData(t, false)
	issuedIn(t, r.Dir)
	_, d, st, err := startData(r)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	dora := config.User{Username: "dora", Role: "director"}
	ref, err := st.CreateFinding("acme", "SQL injection", system)
	if err != nil {
		t.Fatal(err)
	}
	pcap := "\xd4\xc3\xb2\xa1\x02\x00\x04\x00" + strings.Repeat("\x00", 4000)
	if _, err := st.AddFile("acme", ref.Dir, "cap.pcap", strings.NewReader(pcap), dora); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(st.SyncPointers(), st.Archive("acme", dora), st.SyncPointers()); err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join(r.Dir, ".yars", "evidence", "acme")) {
		t.Fatal("the fixture has no evidence")
	}
	return r
}

// The steps of a deletion, done by hand.
func setAside(t *testing.T, r *gitrepo.Repo) {
	t.Helper()
	dir := filepath.Join(r.Dir, "engagements")
	if err := os.Rename(filepath.Join(dir, "acme"), filepath.Join(dir, store.DeletedPrefix+"acme")); err != nil {
		t.Fatal(err)
	}
}

func recordDeleted(t *testing.T, r *gitrepo.Repo) {
	t.Helper()
	d, err := dataDB(r.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.DeleteEngagement(db.DeletedEngagement{Eng: "acme", Type: "pentest", DeletedBy: "dora"}, "1 finding"); err != nil {
		t.Fatal(err)
	}
}

// leaveMain takes acme out of .gitmodules and the index, uncommitted.
func leaveMain(t *testing.T, r *gitrepo.Repo) {
	t.Helper()
	gm := filepath.Join(r.Dir, ".gitmodules")
	b, err := os.ReadFile(gm)
	if err != nil {
		t.Fatal(err)
	}
	write(t, gm, strings.Replace(string(b), store.SubmoduleEntry("acme"), "", 1))
	gitT(t, r.Dir, "add", ".gitmodules")
	gitT(t, r.Dir, "rm", "-q", "--cached", "engagements/acme")
}

func emptyFolder(t *testing.T, r *gitrepo.Repo) {
	t.Helper()
	if err := os.Mkdir(filepath.Join(r.Dir, "engagements", "acme"), 0o700); err != nil {
		t.Fatal(err)
	}
}

func removeFiles(t *testing.T, r *gitrepo.Repo) {
	t.Helper()
	for _, p := range []string{"engagements/" + store.DeletedPrefix + "acme", ".yars/evidence/acme", ".yars/issued/acme"} {
		if err := os.RemoveAll(filepath.Join(r.Dir, filepath.FromSlash(p))); err != nil {
			t.Fatal(err)
		}
	}
}

// deletedWhole checks that nothing of acme is left.
func deletedWhole(t *testing.T, r *gitrepo.Repo, d *db.DB) {
	t.Helper()
	for _, p := range []string{"engagements/acme", "engagements/" + store.DeletedPrefix + "acme", ".yars/evidence/acme", ".yars/issued/acme"} {
		if _, err := os.Lstat(filepath.Join(r.Dir, filepath.FromSlash(p))); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s is there: %v", p, err)
		}
	}
	if link, err := r.Gitlink("HEAD", "engagements/acme"); err != nil || link != "" {
		t.Errorf("the pointer is %q %v", link, err)
	}
	if b, err := os.ReadFile(filepath.Join(r.Dir, ".gitmodules")); err != nil || strings.Contains(string(b), "acme") {
		t.Errorf(".gitmodules: %v\n%s", err, b)
	}
	if s, err := gitIn(r.Dir, "status", "--porcelain"); err != nil || s != "" {
		t.Errorf("main is not clean: %v\n%s", err, s)
	}
	for _, table := range []string{"engagement_meta", "engagement_members", "report_issues", "finding_state"} {
		var n int
		if err := d.QueryRow("SELECT count(*) FROM " + table + " WHERE eng = 'acme'").Scan(&n); err != nil || n != 0 {
			t.Errorf("%d rows in %s, %v", n, table, err)
		}
	}
	if rec, ok, err := d.DeletedEngagement("acme"); err != nil || !ok || rec.Finished == "" {
		t.Errorf("record %+v %v %v", rec, ok, err)
	}
}

func TestStartAfterACutOffDeletion(t *testing.T) {
	for _, c := range []struct {
		name string
		cut  func(t *testing.T, r *gitrepo.Repo)
		undo bool
		new  bool // a creation that a stop cut off is there too
	}{
		{"the folder aside", setAside, true, false},
		{"the folder aside, an empty one in its place", func(t *testing.T, r *gitrepo.Repo) {
			setAside(t, r)
			emptyFolder(t, r)
		}, true, false},
		{"the record", func(t *testing.T, r *gitrepo.Repo) {
			setAside(t, r)
			recordDeleted(t, r)
		}, false, false},
		{"staged in main", func(t *testing.T, r *gitrepo.Repo) {
			setAside(t, r)
			recordDeleted(t, r)
			leaveMain(t, r)
		}, false, false},
		{"an empty folder", func(t *testing.T, r *gitrepo.Repo) {
			setAside(t, r)
			recordDeleted(t, r)
			emptyFolder(t, r)
		}, false, false},
		{"an empty folder and a cut-off creation", func(t *testing.T, r *gitrepo.Repo) {
			setAside(t, r)
			recordDeleted(t, r)
			emptyFolder(t, r)
			write(t, filepath.Join(r.Dir, "engagements", "new", "engagement.yaml"), "name: New\ntype: pentest\n")
		}, false, true},
		{"the main commit", func(t *testing.T, r *gitrepo.Repo) {
			setAside(t, r)
			recordDeleted(t, r)
			leaveMain(t, r)
			gitT(t, r.Dir, "commit", "-qm", "engagement acme: delete")
		}, false, false},
		{"all but the last word", func(t *testing.T, r *gitrepo.Repo) {
			setAside(t, r)
			recordDeleted(t, r)
			leaveMain(t, r)
			gitT(t, r.Dir, "commit", "-qm", "engagement acme: delete")
			removeFiles(t, r)
		}, false, false},
		{"a main commit that was lost", func(t *testing.T, r *gitrepo.Repo) {
			setAside(t, r)
			recordDeleted(t, r)
			removeFiles(t, r)
			d := openDB(t, r.Dir)
			if err := d.FinishDeleted("acme"); err != nil {
				t.Fatal(err)
			}
			d.Close()
		}, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := archivedData(t)
			before := headOf(t, r.Dir)
			c.cut(t, r)
			d, st, out := startLogged(t, r)
			if c.undo {
				if m, err := st.EngMeta("acme"); err != nil || !m.Archived {
					t.Errorf("not archived: %+v %v", m, err)
				}
				refs, err := st.ListFindings("acme")
				if err != nil || len(refs) != 1 {
					t.Fatalf("findings %d %v", len(refs), err)
				}
				if f, _, err := st.OpenEvidence("acme", refs[0].Dir, "cap.pcap", config.User{Username: "dora", Role: "director"}); err != nil {
					t.Errorf("the evidence: %v", err)
				} else {
					f.Close()
				}
				if _, _, err := st.IssueFile("acme", "0.1"); err != nil {
					t.Errorf("the issued report: %v", err)
				}
				if h := headOf(t, r.Dir); h != before {
					t.Error("a commit in main")
				}
			} else {
				deletedWhole(t, r, d)
			}
			want := deletionFinished
			if c.undo {
				want = deletionUndone
			}
			if l := out.With(want); len(l) != 1 || l[0].Str("eng") != "acme" {
				t.Errorf("log:\n%s", out.Text())
			}
			lines := 1
			if c.new {
				lines = 2
				if e, err := st.Engagement("new"); err != nil || e.Name != "New" || len(out.With(cutOffFinished)) != 1 {
					t.Errorf("the new engagement: %+v %v\n%s", e, err, out.Text())
				}
			}
			if len(out.Records()) != lines {
				t.Errorf("log:\n%s", out.Text())
			}
			d.Close()
			head := headOf(t, r.Dir)
			if _, _, out := startLogged(t, r); len(out.Records()) != 0 || headOf(t, r.Dir) != head {
				t.Errorf("the second start did something:\n%s", out.Text())
			}
		})
	}
}

// The folder is back before the rest of the start looks at the engagements:
// the main repository gets the last commit of this one in the same start.
func TestStartUndoesADeletionFirst(t *testing.T) {
	r := archivedData(t)
	gitT(t, filepath.Join(r.Dir, "engagements", "acme"), "commit", "-q", "--allow-empty", "-m", "late")
	head := headOf(t, filepath.Join(r.Dir, "engagements", "acme"))
	setAside(t, r)
	startLogged(t, r)
	if link, err := r.Gitlink("HEAD", "engagements/acme"); err != nil || link != head {
		t.Errorf("the pointer is %q %v, want %s", link, err, head)
	}
}

// yars migrate makes no repository of the empty folder that git leaves for
// the pointer of a deleted engagement.
func TestMigrateLeavesADeletedOneAlone(t *testing.T) {
	r := archivedData(t)
	setAside(t, r)
	recordDeleted(t, r)
	emptyFolder(t, r)
	head := headOf(t, r.Dir)
	code, out, errOut := yars(t, "", "migrate", "--data", r.Dir)
	if code != 0 || !strings.Contains(out, "migrated ") {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	if ownRepo(r.Dir, "acme") || headOf(t, r.Dir) != head {
		t.Error("the deleted engagement is a repository again")
	}
	d, _, _ := startLogged(t, r)
	deletedWhole(t, r, d)
}

// An empty folder that nothing deleted is an engagement that lost its files.
func TestStartStillRefusesAnEmptyFolder(t *testing.T) {
	r := archivedData(t)
	if err := os.RemoveAll(filepath.Join(r.Dir, "engagements", "acme")); err != nil {
		t.Fatal(err)
	}
	emptyFolder(t, r)
	_, d, _, err := startData(r)
	if err == nil {
		d.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "yars migrate") {
		t.Errorf("the start: %v", err)
	}
	if ownRepo(r.Dir, "acme") {
		t.Error("the folder was made a repository")
	}
}

func TestCheckSaysNothingOfADeletedOne(t *testing.T) {
	r := archivedData(t)
	setAside(t, r)
	recordDeleted(t, r)
	emptyFolder(t, r)
	if code, out, errOut := yars(t, "", "check", "--data", r.Dir); code != 0 || !strings.HasSuffix(out, "yars check: no problems\n") {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	write(t, filepath.Join(r.Dir, ".yars", "issued", "other", "0.1.pdf"), "%PDF")
	if code, out, _ := yars(t, "", "check", "--data", r.Dir); code != 1 || !strings.Contains(out, "other") || strings.Contains(out, "acme") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}
