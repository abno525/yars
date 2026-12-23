package backup

import (
	"path/filepath"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// signedIn adds accounts with a session each and turns two-factor login on
// for the first n.
func signedIn(t *testing.T, d *db.DB, n int, names ...string) {
	t.Helper()
	for i, name := range names {
		u := config.User{Username: name, Role: "pentester", PasswordHash: "x"}
		if err := d.AddUser(u); err != nil {
			t.Fatal(err)
		}
		if i < n {
			if err := d.SetTwoFactor(u, "sealed", 0, []string{"h-" + name}, ""); err != nil {
				t.Fatal(err)
			}
		}
		if err := d.CreateSession("s-"+name, name); err != nil {
			t.Fatal(err)
		}
	}
}

func sessions(t *testing.T, d *db.DB) int {
	t.Helper()
	var n int
	if err := d.QueryRow("SELECT count(*) FROM sessions").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Who holds an old backup's cookie is not signed in on the restored server.
// The server the backup is of keeps its sessions.
func TestRestoreEndsSessions(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	signedIn(t, d, 0, "uma", "vic")
	dest := filepath.Join(t.TempDir(), "restored")
	if _, err := Restore(backupFile(t, dir, d, st), dest); err != nil {
		t.Fatal(err)
	}
	d2, err := db.Open(filepath.Join(dest, ".yars", "yars.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	if n := sessions(t, d2); n != 0 {
		t.Errorf("%d sessions in the restored folder", n)
	}
	if n := sessions(t, d); n != 2 {
		t.Errorf("%d sessions left in the running server's", n)
	}
	if _, ok, _ := d2.User("uma"); !ok {
		t.Error("the accounts are gone")
	}
}

func TestRestoreCountsTwoFactor(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	signedIn(t, d, 2, "uma", "vic", "wes")
	zip := backupFile(t, dir, d, st)
	rep, err := Restore(zip, filepath.Join(t.TempDir(), "restored"))
	if err != nil || rep.TwoFactor != 2 {
		t.Errorf("restore: %+v %v", rep, err)
	}
	if rep, err := Verify(zip); err != nil || rep.TwoFactor != 2 {
		t.Errorf("verify: %+v %v", rep, err)
	}
}
