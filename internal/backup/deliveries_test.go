package backup

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/abno525/yars/internal/db"
)

// A restored folder sends nothing that waited at the time of the backup: the
// live server may have delivered it since. A delivered one stays as it was.
func TestRestoreGivesUpWaitingDeliveries(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	hook, err := d.AddWebhook(db.Webhook{URL: "https://hooks.example/a", Events: []string{"chat.posted"}, SecretEnc: "x", Enabled: true, AllEngs: true})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-time.Hour)
	var ids []int64
	for range 3 {
		id, err := d.EnqueueDelivery(hook, "chat.posted", "{}", at)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := d.FinishAttempt(ids[0], 200, "", time.Time{}, at); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "restored")
	rep, err := Restore(backupFile(t, dir, d, st), dest)
	if err != nil || rep.Deliveries != 2 {
		t.Fatalf("%+v %v, want 2 deliveries given up", rep, err)
	}
	d2, err := db.Open(filepath.Join(dest, ".yars", "yars.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	if n, err := d2.PendingDeliveries(); err != nil || n != 0 {
		t.Errorf("%d deliveries wait after the restore (%v)", n, err)
	}
	for i, id := range ids {
		x, err := d2.Delivery(id)
		state, why := db.DeliveryFailed, "given up by a restore"
		if i == 0 {
			state, why = db.DeliveryOK, ""
		}
		if err != nil || x.State != state || x.Error != why || x.Finished == "" {
			t.Errorf("delivery %d: %+v %v", id, x, err)
		}
	}
	// the webhook stays on, and none of them counts towards its switch-off
	if h, ok, err := d2.WebhookByID(hook); err != nil || !ok || !h.Enabled || h.Failures != 0 {
		t.Errorf("webhook %+v %v %v", h, ok, err)
	}
	if n, err := d.PendingDeliveries(); err != nil || n != 2 {
		t.Errorf("the live folder has %d waiting (%v), want 2", n, err)
	}
}
