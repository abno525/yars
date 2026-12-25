package store

import (
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// Notifications lists u's newest notifications (unread: only unread ones),
// leaving out those of engagements u can't see.
func (s *Store) Notifications(u config.User, unread bool, limit int) ([]db.Notification, error) {
	if s.db == nil {
		return nil, ErrNoDB
	}
	return s.db.NotificationsFor(u.Username, s.SeesAll(u), unread, limit)
}

// NotificationPage is a page of u's notifications newest first, as
// Notifications filters them, of the engagements engs when given, older
// than the id before (0: from the newest).
func (s *Store) NotificationPage(u config.User, unread bool, engs []string, before int64, limit int) ([]db.Notification, error) {
	if s.db == nil {
		return nil, ErrNoDB
	}
	return s.db.NotificationPage(u.Username, s.SeesAll(u), unread, engs, before, limit)
}

// UnreadNotes lists u's newest unread notifications, as Notifications
// filters them, without the events in skip and the engagements in skipEngs,
// at most limit, and how many there are in all.
func (s *Store) UnreadNotes(u config.User, skip, skipEngs []string, limit int) ([]db.Notification, int, error) {
	if s.db == nil {
		return nil, 0, nil
	}
	return s.db.UnreadNotes(u.Username, s.SeesAll(u), skip, skipEngs, limit)
}

// MarkNotesRead marks read what UnreadNotes lists for the same filters.
func (s *Store) MarkNotesRead(u config.User, skip, skipEngs []string) error {
	if s.db == nil {
		return ErrNoDB
	}
	return s.db.MarkNotesRead(u.Username, s.SeesAll(u), skip, skipEngs)
}

// UnreadCount is how many of u's notifications of engagements u can see
// are unread (the notifications page).
func (s *Store) UnreadCount(u config.User) (int, error) {
	if s.db == nil {
		return 0, nil
	}
	return s.db.UnreadCountFor(u.Username, s.SeesAll(u))
}
