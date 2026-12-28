package store

import (
	"fmt"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// The webhooks, the retention days and the personal keys: each change is
// stored together with its line in the audit log or not at all (db.Line). A
// new webhook and a new secret come from webhook.Service, which makes the
// secret.

// mayWebhooks asks whether actor may change webhooks.
func (s *Store) mayWebhooks(actor config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	if !actor.IsAdmin {
		return &workflow.Denied{Reason: "only an admin can change webhooks"}
	}
	return nil
}

// UpdateWebhook stores webhook h.ID as h says, all but its secret; detail is
// what the audit log says of it. base must be the Base of the webhook actor was
// shown, else ErrConflict: an older page would switch one on again that was
// switched off meanwhile.
func (s *Store) UpdateWebhook(h db.Webhook, base, detail string, actor config.User) error {
	if err := s.mayWebhooks(actor); err != nil {
		return err
	}
	return s.db.Tx(func(tx *db.Tx) error {
		now, ok, err := tx.WebhookByID(h.ID)
		switch {
		case err != nil:
			return err
		case !ok:
			return ErrNotFound
		case now.Base() != base:
			return ErrConflict
		}
		if err := tx.UpdateWebhook(h); err != nil {
			return err
		}
		return tx.Audit(actor.Username, "webhook.edit", h.URL, detail)
	})
}

// SetWebhookEnabled turns webhook h on or off. One that is so already stays as
// it is: no line in the audit log, and the count of its failures goes on.
func (s *Store) SetWebhookEnabled(h db.Webhook, on bool, actor config.User) error {
	if err := s.mayWebhooks(actor); err != nil {
		return err
	}
	if h.Enabled == on {
		return nil
	}
	action := "webhook.disable"
	if on {
		action = "webhook.enable"
	}
	return s.db.SetWebhookEnabled(h.ID, on, db.Line{Actor: actor.Username, Action: action, Target: h.URL})
}

// DeleteWebhook removes webhook h and its deliveries.
func (s *Store) DeleteWebhook(h db.Webhook, actor config.User) error {
	if err := s.mayWebhooks(actor); err != nil {
		return err
	}
	return s.db.DeleteWebhook(h.ID, db.Line{Actor: actor.Username, Action: "webhook.delete", Target: h.URL})
}

// SetRetention stores how long the server keeps things (db.SetRetention). base
// must be the Base of the numbers actor was shown, else ErrConflict.
func (s *Store) SetRetention(r db.Retention, base string, actor config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	if !actor.IsAdmin {
		return &workflow.Denied{Reason: "only an admin can change how long things are kept"}
	}
	return s.db.Tx(func(tx *db.Tx) error {
		now, err := tx.Retention()
		if err != nil {
			return err
		}
		if now.Base() != base {
			return ErrConflict
		}
		if err := tx.SetRetention(r); err != nil {
			return err
		}
		return tx.Audit(actor.Username, "setting.retention", "",
			fmt.Sprintf("audit %d · check runs %d · sessions %d · archived engagements %d", r.AuditDays, r.CheckRunDays, r.SessionDays, r.ArchiveDays))
	})
}

// SetOwnKey stores actor's encrypted key for service; ending is what the audit
// log shows of it.
func (s *Store) SetOwnKey(service, enc, ending string, actor config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	return s.db.SetConnection(actor.Username, service, enc, db.Line{Actor: actor.Username, Action: "connection.set", Target: service, Detail: ending})
}

// DeleteOwnKey removes actor's key for service.
func (s *Store) DeleteOwnKey(service string, actor config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	return s.db.DeleteConnection(actor.Username, service, db.Line{Actor: actor.Username, Action: "connection.remove", Target: service})
}
