package backup

// testdata/backup-1.0.zip is a backup the released 1.0.0 wrote, of made-up
// data, built once from the top of this checkout (<checkout> is its absolute
// path):
//
//	git worktree add --detach <scratch>/v1 v1.0.0
//	go -C <scratch>/v1 build -o <scratch>/yars-1.0 ./cmd/yars
//	<scratch>/yars-1.0 seed --data <scratch>/data10 --engagements 1 --findings 3 --messages 5
//	<scratch>/yars-1.0 backup --data <scratch>/data10 --out <checkout>/internal/backup/testdata/backup-1.0.zip
//	git worktree remove <scratch>/v1
//
// seed makes the folder itself, so no init comes before it, and makes no
// secret.key.

import (
	"path/filepath"
	"testing"

	"github.com/abno525/yars/internal/db"
)

// A backup of 1.0 restores: it is point-in-time, with the schema of 1.0 in
// the report, and its database is migrated.
func TestRestoreBackupOf10(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "restored")
	rep, err := Restore(filepath.Join("testdata", "backup-1.0.zip"), dest)
	if err != nil {
		t.Fatal(err)
	}
	want := Report{Schema: 38, Engagements: 1, Findings: 3, PointInTime: true}
	if rep != want {
		t.Fatalf("report %+v, want %+v", rep, want)
	}
	// before anything opens it: db.Open would migrate it too
	p := filepath.Join(dest, ".yars", "yars.db")
	if v, err := db.SchemaOf(p); err != nil || v != db.SchemaVersion {
		t.Errorf("restored database at %d %v, want %d", v, err, db.SchemaVersion)
	}
	if got := listAll(t, openRestored(t, dest), "e001"); len(got) != 3 {
		t.Errorf("findings %v", got)
	}
	d, err := db.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if n, err := d.ChatCount(); err != nil || n != 5 {
		t.Errorf("%d chat messages %v, want 5", n, err)
	}
}
