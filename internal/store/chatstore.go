package store

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// Chat returns the finding's chat messages and workflow events (empty when
// none, or without a database). It asks nobody's rights: what a person reads
// comes from ChatOf.
func (s *Store) Chat(engID, dir string) ([]chat.Message, error) {
	ref, err := s.Finding(engID, dir)
	if err != nil || s.db == nil {
		return nil, err
	}
	return s.db.Messages(ref.EngID, ref.F.Meta.ID)
}

// ChatOf is the chat of a finding the caller already loaded, as Chat gives it,
// for u: ErrNotFound for who may not see the engagement.
func (s *Store) ChatOf(ref FindingRef, u config.User) ([]chat.Message, error) {
	if s.db == nil {
		return nil, nil
	}
	if ok, err := s.Sees(u, ref.EngID); err != nil || !ok {
		return nil, cmpErr(err, ErrNotFound)
	}
	return s.db.Messages(ref.EngID, ref.F.Meta.ID)
}

// EngagementChat returns the chat of every finding in an engagement, keyed
// by finding ID (one query), for the index. It asks nobody's rights, as Chat:
// the index leaves out what its reader may not see.
func (s *Store) EngagementChat(engID string) (map[string][]chat.Message, error) {
	if s.db == nil {
		return map[string][]chat.Message{}, nil
	}
	return s.db.AllMessages(engID)
}

// ErrInvalidChat wraps rejected chat input.
var ErrInvalidChat = errors.New("invalid chat message")

// PanelTargets are the non-text parts of a finding a comment may point at.
var PanelTargets = []string{"Details", "Assets", "CVSS", "Classification"}

// HideThread hides (on) or shows a resolved thread of the finding for u
// only. Open threads can't be hidden; showing is always allowed.
func (s *Store) HideThread(engID, dir, thread string, on bool, u config.User) error {
	if err := s.mayRead(engID, u); err != nil {
		return err
	}
	ref, err := s.Finding(engID, dir)
	if err != nil {
		return err
	}
	if on {
		msgs, err := s.ChatOf(ref, u)
		if err != nil {
			return err
		}
		ok := false
		for _, it := range chat.Timeline(msgs) {
			if it.Thread != nil && it.Thread.Root.ID == thread {
				if !it.Thread.Resolved {
					return fmt.Errorf("%w: only a resolved thread can be hidden", ErrInvalidChat)
				}
				ok = true
			}
		}
		if !ok {
			return fmt.Errorf("%w: no thread %s", ErrInvalidChat, thread)
		}
	}
	return s.db.SetChatHidden(u.Username, engID, ref.F.Meta.ID, thread, on)
}

// HiddenThreads returns the threads of the finding that u hid.
func (s *Store) HiddenThreads(engID, dir string, u config.User) (map[string]bool, error) {
	if s.db == nil {
		return map[string]bool{}, nil
	}
	ref, err := s.Finding(engID, dir)
	if err != nil {
		return nil, err
	}
	return s.db.ChatHidden(u.Username, engID, ref.F.Meta.ID)
}

// EditChat replaces the text of u's own message id of the finding (database,
// no commit). Only a person's message is its writer's to change: a workflow
// event, a resolve or reopen marker, a check's thread, an AI reply and
// another account's message are refused (*workflow.Denied), as is every
// write to an archived engagement. The text passes the rules of a new
// message; a message in a resolved thread, a deleted one and an unknown id
// are ErrInvalidChat. The text it had is kept in the database, and the audit
// log names who and which message, never the text. Nobody is notified, and
// the notices the writer's messages in that thread left lose their text.
func (s *Store) EditChat(engID, dir, id, text string, u config.User) error {
	return s.changeMessage(engID, dir, id, &text, u)
}

// DeleteChat takes message id of the finding back, u's own or, for a director
// or a lead of the engagement, any person's: a password somebody wrote must not
// stay because its writer is gone. The line keeps its place, user and time, says
// who deleted it and loses its text, with every earlier text an edit kept and
// the text of the notices about it. It is allowed in every state of the finding
// and of the thread but an archived engagement; what EditChat refuses to
// everybody is refused here too. Deleting a deleted message changes nothing.
func (s *Store) DeleteChat(engID, dir, id string, u config.User) error {
	return s.changeMessage(engID, dir, id, nil, u)
}

// changeMessage edits (text set) or deletes message id as u, who sees the
// engagement (mayRead): a writer who left the team changes nothing there.
func (s *Store) changeMessage(engID, dir, id string, text *string, u config.User) error {
	if err := s.mayRead(engID, u); err != nil {
		return err
	}
	ref, err := s.Finding(engID, dir)
	if err != nil {
		return err
	}
	what, next := "delete", ""
	if text != nil {
		what, next = "edit", strings.TrimSpace(*text)
		if err := chat.Validate(nil, chat.Message{Text: next}); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidChat, err)
		}
	}
	fid := ref.F.Meta.ID
	changed := false
	// everything is read and checked inside the write transaction, on the
	// rows of this engagement and finding only: a message's id is unique
	// over the whole table, and one of another engagement must not be
	// reached through this one's address (its team, its archive)
	seq, err := s.db.TxForSeq(engID, func(tx *db.Tx) error {
		changed = false
		if err := openIn(tx, engID, fid); err != nil {
			return err
		}
		msgs, err := tx.Messages(engID, fid)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(msgs, func(m chat.Message) bool { return m.ID == id })
		if i < 0 {
			return fmt.Errorf("%w: no message %s", ErrInvalidChat, id)
		}
		m := msgs[i]
		if !m.Own() {
			return &workflow.Denied{Reason: "only a person's message can be edited or deleted"}
		}
		if m.User != u.Username {
			if text != nil {
				return &workflow.Denied{Reason: "only its writer can edit a message"}
			}
			in, err := s.inTx(tx, u, engID)
			if err != nil {
				return err
			}
			if !workflow.AtLeast(in, "director") {
				return &workflow.Denied{Reason: "only its writer, a director or a lead of this engagement can delete a message"}
			}
		}
		now := time.Now().UTC().Truncate(time.Second)
		if text == nil {
			if m.Deleted {
				return nil // deleted before (a second click)
			}
			changed, err = tx.DeleteMessage(engID, fid, id, u.Username, now)
			return err
		}
		if m.Deleted {
			return fmt.Errorf("%w: the message was deleted", ErrInvalidChat)
		}
		root := m.ID
		if m.Reply != "" {
			root = m.Reply
		}
		for _, it := range chat.Timeline(msgs) {
			if t := it.Thread; t != nil && t.Root.ID == root && t.Resolved {
				return fmt.Errorf("%w: the thread is resolved; reopen it first", ErrInvalidChat)
			}
		}
		if m.Text == next {
			return nil // nothing to keep or to tell
		}
		changed, err = tx.EditMessage(engID, fid, id, next, now)
		return err
	})
	if err != nil || !changed {
		return err
	}
	// who and which message, never the text
	s.audit(u.Username, "chat."+what, engID+"/"+fid, "message "+id)
	s.notify(Change{Eng: engID, Fid: fid, Kind: ChangeChat, Seq: seq})
	return nil
}

// PostChat validates and stores a message as u, who sees the engagement
// (mayRead; database, no commit). ID,
// time and user are filled in; the returned message is what was stored.
func (s *Store) PostChat(engID, dir string, m chat.Message, u config.User) (chat.Message, error) {
	// the token is the account's for this call (an MCP call), never the
	// caller's message
	m.ID, m.TS, m.User, m.Event, m.Kind, m.Token = chat.NewID(), time.Now().UTC().Truncate(time.Second), u.Username, "", "", u.Token
	m.Text = strings.TrimSpace(m.Text)
	if m.Resolves != "" || m.Reopens != "" {
		m.Text, m.Section = "", "" // markers carry no content
	}
	if m.Reply != "" {
		m.Section = "" // the thread carries the section
	}
	if err := s.mayRead(engID, u); err != nil {
		return m, err
	}
	ref, err := s.Finding(engID, dir)
	if err != nil {
		return m, err
	}
	if m.Section != "" {
		if _, ok := ref.F.Section(m.Section); !ok && !slices.Contains(s.Config().Sections, m.Section) && !slices.Contains(PanelTargets, m.Section) {
			return m, fmt.Errorf("%w: unknown section %q", ErrInvalidChat, m.Section)
		}
	}
	// validate against the chat inside the write transaction, so two
	// concurrent posts (e.g. resolving the same thread) can't both pass
	fid := ref.F.Meta.ID
	replyTo := ""
	// a resolve or reopen marker: the thread it ends or opens, and its section
	thread := cmp.Or(m.Resolves, m.Reopens)
	threadSection := ""
	seq, err := s.db.TxForSeq(engID, func(tx *db.Tx) error {
		if err := openIn(tx, engID, fid); err != nil {
			return err
		}
		existing, err := tx.Messages(engID, fid)
		if err != nil {
			return err
		}
		if err := chat.Validate(existing, m); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidChat, err)
		}
		if m.Reply != "" {
			if i := slices.IndexFunc(existing, func(x chat.Message) bool { return x.ID == m.Reply }); i >= 0 {
				replyTo = existing[i].User
			}
		}
		if i := slices.IndexFunc(existing, func(x chat.Message) bool { return x.ID == thread }); thread != "" && i >= 0 {
			threadSection = existing[i].Section
		}
		return tx.AddMessage(engID, fid, m)
	})
	if err != nil {
		return m, err
	}
	s.notify(Change{Eng: engID, Fid: fid, Kind: ChangeChat, Seq: seq})
	switch {
	case m.Text != "":
		ev := userEvent(EventChat, u, ref)
		ev.MsgID, ev.Text, ev.Section, ev.Reply, ev.ReplyTo = m.ID, m.Text, m.Section, m.Reply, replyTo
		s.Emit(ev)
	case thread != "":
		ev := userEvent(EventResolved, u, ref)
		ev.Action = "resolve"
		if m.Reopens != "" {
			ev.Action = "reopen"
		}
		ev.MsgID, ev.Reply, ev.Section = m.ID, thread, threadSection
		s.Emit(ev)
	}
	return m, nil
}
