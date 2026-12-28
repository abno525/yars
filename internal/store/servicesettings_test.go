package store

import (
	"testing"

	"github.com/abno525/yars/internal/db"
)

// Only an admin changes the webhooks and the retention days: a director is
// refused, and nothing changes.
func TestServiceSettingsAdminOnly(t *testing.T) {
	s, _ := withEngagement(t)
	h := db.Webhook{URL: "https://hooks.example/x", Events: []string{EventChat}, SecretEnc: "x", Enabled: true, AllEngs: true}
	var err error
	if h.ID, err = s.db.AddWebhook(h); err != nil {
		t.Fatal(err)
	}
	was, err := s.db.Retention()
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func() error{
		"edit": func() error {
			return s.UpdateWebhook(db.Webhook{ID: h.ID, URL: "https://hooks.example/y"}, h.Base(), "", uDora)
		},
		"switch":    func() error { return s.SetWebhookEnabled(h, false, uDora) },
		"delete":    func() error { return s.DeleteWebhook(h, uDora) },
		"retention": func() error { return s.SetRetention(db.Retention{AuditDays: 400}, was.Base(), uDora) },
	} {
		if err := change(); !denied(err) {
			t.Errorf("%s by a director: %v", name, err)
		}
	}
	if now, ok, err := s.db.WebhookByID(h.ID); err != nil || !ok || now.URL != h.URL || !now.Enabled {
		t.Errorf("webhook %+v %v %v", now, ok, err)
	}
	if now, err := s.db.Retention(); err != nil || now != was {
		t.Errorf("retention %+v, was %+v (%v)", now, was, err)
	}
}
