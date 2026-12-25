package db

import (
	"path/filepath"
	"testing"

	"github.com/abno525/yars/internal/config"
)

// An account that saved its notification choices before 1.1.1 gets the notices
// of a hand over and of a credit in app, as the default has them.
func TestHandOverNoticeDefaults(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "y.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.AddUser(config.User{Username: "saved", Role: "pentester"}); err != nil {
		t.Fatal(err)
	}
	if err := d.SetNotifyChoices("saved", []NotifyChoice{{"returned", "email", true}, {"returned", "app", false}}); err != nil {
		t.Fatal(err)
	}
	if d.Wants("saved", "credited", "app") {
		t.Fatal("on before the migration")
	}
	for range 2 {
		rerun(t, d, "056-hand-over-notices")
		for _, k := range HandOverNoticeKeys {
			if !d.Wants("saved", k, "app") || d.Wants("saved", k, "email") {
				t.Errorf("%s: app %v, email %v", k, d.Wants("saved", k, "app"), d.Wants("saved", k, "email"))
			}
		}
	}
	if d.Wants("saved", "returned", "app") {
		t.Error("the migration changed a saved choice")
	}
}
