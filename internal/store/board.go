package store

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// The team board: an engagement's notes ("leads") and their analysis
// threads, kept in the database only (never in git, exports or clones).
// Any user who can see the engagement may write on its board; the actor is
// recorded on every entry. Only Make finding copies a note's text into the
// client-facing finding.

type (
	Note       = db.Note
	NoteMsg    = db.NoteMsg
	NoteFilter = db.NoteFilter
	Unseen     = db.Unseen
)

var (
	// ErrBoardStale: the note is no longer in the state the user saw.
	ErrBoardStale = db.ErrBoardStale
	// ErrBoardLocked: the note became a finding (read only).
	ErrBoardLocked = db.ErrBoardLocked
)

// NoteStates are a note's states in board order; Set state offers every one
// but dismissed (Dismiss asks why).
var NoteStates = []string{"open", "analyzing", "confirmed", "info", "dismissed"}

// Limits of what a note holds.
const (
	MaxNoteTitle  = 200
	MaxNoteHost   = 2000
	MaxNoteReason = 1000
)

// FieldError is an invalid value of one form field.
type FieldError struct{ Field, Msg string }

func (e *FieldError) Error() string { return ErrInvalidValue.Error() + ": " + e.Msg }
func (e *FieldError) Unwrap() error { return ErrInvalidValue }

func fieldErr(field, msg string) error { return &FieldError{Field: field, Msg: msg} }

// NoteID is how a note is named: L-001.
func NoteID(num int) string { return fmt.Sprintf("L-%03d", num) }

var noteRe = regexp.MustCompile(`^[Ll]-(\d{1,6})$`)

// ParseNoteID reads "L-014" (or "14").
func ParseNoteID(s string) (int, bool) {
	if m := noteRe.FindStringSubmatch(s); m != nil {
		s = m[1]
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 999999 || strings.Trim(s, "0123456789") != "" {
		return 0, false
	}
	return n, true
}

// board checks that the board of eng can be used: a database and an
// engagement.
func (s *Store) board(eng string) error {
	if s.db == nil {
		return ErrNoDB
	}
	_, err := s.Engagement(eng)
	return err
}

// boardErr maps the database's errors to the store's.
func boardErr(err error) error {
	if errors.Is(err, db.ErrNotFound) {
		return ErrNotFound
	}
	return err
}

// boardWritten ends a write on eng's board: when it went through (err is
// nil), the subscribers are told, else the error is the store's.
func (s *Store) boardWritten(eng string, err error) error {
	if err != nil {
		return boardErr(err)
	}
	s.notify(Change{Eng: eng, Kind: ChangeBoard})
	return nil
}

func oneLine(field, label, v string, max int, required bool) (string, error) {
	v = strings.TrimSpace(v)
	switch {
	case v == "" && required:
		return "", fieldErr(field, "Required")
	case strings.ContainsAny(v, "\r\n"):
		return "", fieldErr(field, label+": one line")
	case len([]rune(v)) > max:
		return "", fieldErr(field, fmt.Sprintf("%s: at most %d characters", label, max))
	}
	return v, nil
}

func noteText(text string) (string, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return "", fieldErr("text", "Required")
	}
	if len([]rune(text)) > chat.MaxText {
		return "", fieldErr("text", fmt.Sprintf("At most %d characters", chat.MaxText))
	}
	return text, nil
}

// CreateNote adds a note to eng's board: a title (one line), an optional
// host, the first message and a starting state (open or info).
func (s *Store) CreateNote(eng, title, host, state, text string, u config.User) (Note, error) {
	if err := s.board(eng); err != nil {
		return Note{}, err
	}
	title, err := oneLine("title", "Title", title, MaxNoteTitle, true)
	if err != nil {
		return Note{}, err
	}
	if host, err = oneLine("host", "Host", host, MaxNoteHost, false); err != nil {
		return Note{}, err
	}
	if state == "" {
		state = "open"
	}
	if state != "open" && state != "info" {
		return Note{}, fieldErr("state", "Open or Info")
	}
	if text, err = noteText(text); err != nil {
		return Note{}, err
	}
	// the first message is what Make finding makes the description of
	if finding.ValidateBody(text) != nil {
		return Note{}, fieldErr("text", "No ## heading or open ``` fence: it becomes the description")
	}
	n, err := s.db.CreateNote(db.Note{Eng: eng, Title: title, Host: host, Author: u.Username, State: state}, text)
	if err = s.boardWritten(eng, err); err == nil {
		s.boardPosted(n, text, u)
	}
	return n, err
}

// boardPosted tells of a message on lead n that names someone (@name), once
// the message is stored. The board is in the database only: the event is for
// notifications, no webhook takes it.
func (s *Store) boardPosted(n Note, text string, u config.User) {
	if len(Mentions(text)) == 0 {
		return
	}
	s.Emit(Event{Kind: EventBoard, Actor: u.Username, Token: u.Token, Eng: n.Eng, Note: NoteID(n.Num), Title: n.Title, Text: text})
}

// Note returns one note of eng, for u (mayRead).
func (s *Store) Note(eng string, num int, u config.User) (Note, error) {
	if err := s.mayRead(eng, u); err != nil {
		return Note{}, err
	}
	n, err := s.db.Note(eng, num)
	return n, boardErr(err)
}

// Notes returns eng's notes that f picks, the latest activity first, for u
// (mayRead).
func (s *Store) Notes(eng string, f NoteFilter, u config.User) ([]Note, error) {
	if err := s.mayRead(eng, u); err != nil {
		return nil, err
	}
	if f.State != "" && !slices.Contains(NoteStates, f.State) {
		f.State = ""
	}
	return s.db.Notes(eng, f)
}

// NoteCounts counts eng's notes by state, for u (mayRead).
func (s *Store) NoteCounts(eng string, u config.User) (map[string]int, error) {
	if err := s.mayRead(eng, u); err != nil {
		return nil, err
	}
	return s.db.NoteCounts(eng)
}

// NoteMessages returns a note's timeline: the first message and the newest
// limit-1 entries (older: how many are left out), for u (mayRead).
func (s *Store) NoteMessages(eng string, num, limit int, u config.User) ([]NoteMsg, int, error) {
	if err := s.mayRead(eng, u); err != nil {
		return nil, 0, err
	}
	return s.db.NoteMessages(eng, num, limit)
}

// NoteStamp changes with every board write of eng, for u (mayRead).
func (s *Store) NoteStamp(eng string, u config.User) (int64, error) {
	if err := s.mayRead(eng, u); err != nil {
		return 0, err
	}
	return s.db.NoteStamp(eng)
}

// PostNote adds u's message to a note.
func (s *Store) PostNote(eng string, num int, text string, u config.User) error {
	if err := s.board(eng); err != nil {
		return err
	}
	text, err := noteText(text)
	if err != nil {
		return err
	}
	_, err = s.db.PostNote(eng, num, u.Username, text)
	if err = s.boardWritten(eng, err); err != nil {
		return err
	}
	if len(Mentions(text)) > 0 {
		// the lead's title, for the notice; the message is stored either way
		if n, err := s.db.Note(eng, num); err == nil {
			s.boardPosted(n, text, u)
		}
	}
	return nil
}

func validState(st string) bool { return slices.Contains(NoteStates, st) }

// SetNoteState moves a note from the state the user saw (from) to another
// one; dismissing goes through DismissNote.
func (s *Store) SetNoteState(eng string, num int, from, to string, u config.User) error {
	if err := s.board(eng); err != nil {
		return err
	}
	switch {
	case !validState(from) || !validState(to):
		return fieldErr("state", "Unknown state")
	case to == "dismissed":
		return fieldErr("state", "Dismiss asks for a reason")
	case to == from:
		return fieldErr("state", "Already "+to)
	}
	return s.boardWritten(eng, s.db.SetNoteState(eng, num, u.Username, from, to, ""))
}

// DismissNote dismisses a note, with a reason.
func (s *Store) DismissNote(eng string, num int, from, reason string, u config.User) error {
	if err := s.board(eng); err != nil {
		return err
	}
	if !validState(from) {
		return fieldErr("state", "Unknown state")
	}
	if from == "dismissed" {
		return fieldErr("state", "Already dismissed")
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return fieldErr("reason", "Required")
	}
	if len([]rune(reason)) > MaxNoteReason {
		return fieldErr("reason", fmt.Sprintf("At most %d characters", MaxNoteReason))
	}
	return s.boardWritten(eng, s.db.SetNoteState(eng, num, u.Username, from, "dismissed", reason))
}

// SetNoteSeverity sets a note's likely severity: one of the configured
// severities, or "" (unset).
func (s *Store) SetNoteSeverity(eng string, num int, sev string, u config.User) error {
	if err := s.board(eng); err != nil {
		return err
	}
	if sev != "" && !slices.Contains(s.Config().Severities, sev) {
		return fieldErr("severity", "Unknown severity")
	}
	return s.boardWritten(eng, s.db.SetNoteSeverity(eng, num, u.Username, sev))
}

// NoteBase identifies a note's title and host as a page showed them, for
// EditNote.
func NoteBase(n Note) string { return BodyHash(n.Title + "\x00" + n.Host) }

// EditNote gives a note another title and host, as u: anyone who sees the
// engagement may, as with every board change, and the timeline records who.
// base is NoteBase of the note the form was drawn from: when title or host
// changed since, it is ErrBoardStale ("" is not checked). A note that is a
// finding, or is being made one, is ErrBoardLocked; an archived engagement
// ErrArchived. The first message is not part of an edit.
func (s *Store) EditNote(eng string, num int, base, title, host string, u config.User) error {
	if err := s.board(eng); err != nil {
		return err
	}
	title, err := oneLine("title", "Title", title, MaxNoteTitle, true)
	if err != nil {
		return err
	}
	if host, err = oneLine("host", "Host", host, MaxNoteHost, false); err != nil {
		return err
	}
	var same func(string, string) bool
	if base != "" {
		same = func(t, h string) bool { return NoteBase(Note{Title: t, Host: h}) == base }
	}
	return s.boardWritten(eng, s.db.EditNote(eng, num, u.Username, title, host, same))
}

// LeadOf is the note of eng's board that became finding fid, as its ID
// ("L-004"); "" when the finding was not made from one, or without a
// database. u reads it (mayRead).
func (s *Store) LeadOf(eng, fid string, u config.User) (string, error) {
	if s.db == nil {
		return "", nil
	}
	if err := s.mayRead(eng, u); err != nil {
		return "", err
	}
	num, err := s.db.NoteOfFinding(eng, fid)
	if err != nil || num == 0 {
		return "", err
	}
	return NoteID(num), nil
}

// MakeFinding makes a draft finding of a confirmed or info note, as u (its
// author): the note's title, its host as the asset, its first message as
// the description (the Description section, else the first configured
// one) and its likely severity, in one commit. The note then links to the
// finding and is read only. A claim makes sure only one finding is made. A lead
// of a scan issue gives every asset of the issue, which then is the finding's.
// Whoever wrote the note found it (found_by), unless a scanner did.
func (s *Store) MakeFinding(eng string, num int, u config.User) (FindingRef, error) {
	return s.MakeFindingFor(eng, num, "", u)
}

// MakeFindingFor is MakeFinding with writer, an enabled account on the team, as
// the finding's author ("" is u). They are told.
func (s *Store) MakeFindingFor(eng string, num int, writer string, u config.User) (FindingRef, error) {
	if err := s.board(eng); err != nil {
		return FindingRef{}, err
	}
	if writer = strings.TrimSpace(writer); writer == "" {
		writer = u.Username
	}
	if writer != u.Username {
		err := s.checkNew(CoAuthorList, eng, nil, nil, []string{writer})
		var d *workflow.Denied
		if errors.As(err, &d) {
			return FindingRef{}, fieldErr("writer", d.Reason)
		}
		if err != nil {
			return FindingRef{}, err
		}
	}
	// before the note's state, which cannot be changed there; the claim
	// checks it again in its transaction
	if s.Archived(eng) {
		return FindingRef{}, ErrArchived
	}
	n, err := s.db.Note(eng, num)
	if err != nil {
		return FindingRef{}, boardErr(err)
	}
	if n.Finding == "" && !n.Pending && n.State != "confirmed" && n.State != "info" {
		return FindingRef{}, fieldErr("state", "Only a confirmed or info note becomes a finding")
	}
	scanned, err := s.db.ScanAssetsOf(eng, NoteID(num), 1)
	if err != nil {
		return FindingRef{}, err
	}
	if len(scanned) > 0 {
		// no import adds assets until the issue is the finding's; too many are
		// refused before the claim
		defer s.scanLock(eng)()
		if _, err := s.leadAssets(n); err != nil {
			return FindingRef{}, err
		}
	}
	if s.beforeClaim != nil {
		s.beforeClaim()
	}
	if err := s.db.ClaimNote(eng, num); err != nil {
		return FindingRef{}, boardErr(err)
	}
	// the note as claimed: nothing changes it any more
	if n, err = s.db.Note(eng, num); err != nil {
		s.db.UnclaimNote(eng, num)
		return FindingRef{}, boardErr(err)
	}
	ref, err := s.findingOfNote(n, len(scanned) > 0, writer, u)
	if err != nil {
		s.db.UnclaimNote(eng, num)
		return FindingRef{}, err
	}
	// the finding exists now: the claim must not be given back (a restart
	// would offer Make finding again), so the link is tried twice
	if err = s.db.LinkNote(eng, num, u.Username, ref.F.Meta.ID); err != nil {
		s.Log().Warn("team board: a note's link to its finding is tried again", "eng", eng, "note", NoteID(num), "finding", ref.F.Meta.ID, "err", err)
		err = s.db.LinkNote(eng, num, u.Username, ref.F.Meta.ID)
	}
	if len(scanned) > 0 {
		s.moveScan(eng, NoteID(num), ref)
	}
	// without the link too: the lead is claimed, so read only by now
	s.notify(Change{Eng: eng, Kind: ChangeBoard})
	if writer != u.Username {
		s.tellHandedOver(ref, u)
	}
	return ref, err
}

// noteAsset is a note's host as a finding's asset (none for "").
func noteAsset(host string) []finding.Asset {
	if host == "" {
		return nil
	}
	if p, err := url.Parse(host); err == nil && p.Scheme != "" && p.Host != "" {
		return []finding.Asset{{URL: host}}
	}
	return []finding.Asset{{Host: host}}
}

// findingOfNote makes the finding of a note; scanned: the note is a scan
// issue's lead. writer is its author, u who makes it.
func (s *Store) findingOfNote(n Note, scanned bool, writer string, u config.User) (FindingRef, error) {
	msgs, _, err := s.db.NoteMessages(n.Eng, n.Num, 2)
	if err != nil {
		return FindingRef{}, err
	}
	text := ""
	if len(msgs) > 0 {
		text = msgs[0].Text
	}
	if err := finding.ValidateBody(text); err != nil {
		return FindingRef{}, fmt.Errorf("%w: the first message can't be a description: %v", ErrInvalidBody, err)
	}
	sections := s.Config().Sections
	sec := "Description"
	if !slices.Contains(sections, sec) && len(sections) > 0 {
		sec = sections[0]
	}
	assets := noteAsset(n.Host)
	if scanned {
		if assets, err = s.leadAssets(n); err != nil {
			return FindingRef{}, err
		}
	}
	if assets, err = CleanAssets(assets); err != nil {
		return FindingRef{}, err
	}
	title := CleanTitle(n.Title)
	return s.createFinding(n.Eng, title, AuthorOf(u), func(id string) (*finding.Finding, error) {
		f := finding.New(id, title, writer, sections)
		if !scanned && n.Author != writer && finding.ValidName(n.Author) {
			if err := setNames(f, "found_by", []string{n.Author}); err != nil {
				return nil, err
			}
		}
		if len(sections) > 0 {
			f.SetSection(sec, text+"\n")
		}
		if len(assets) > 0 {
			if err := f.SetMeta("assets", assets); err != nil {
				return nil, err
			}
		}
		if n.Severity != "" {
			if err := f.SetMeta("severity", n.Severity); err != nil {
				return nil, err
			}
		}
		if scanned && len(f.Bytes()) > maxScanDraft {
			return nil, errScanAssetText
		}
		return f, nil
	})
}

// SeeNote records that u saw a note as it is now.
func (s *Store) SeeNote(eng string, num int, u config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	return s.db.SeeNote(u.Username, eng, num)
}

// UnseenQueue lists up to limit notes with something new to u, newest
// first, of those of engs that u may see, and how many there are in all.
func (s *Store) UnseenQueue(u config.User, engs []string, limit int) ([]Unseen, int, error) {
	if s.db == nil {
		return nil, 0, nil
	}
	keep, err := s.seenEngs(u, engs)
	if err != nil {
		return nil, 0, err
	}
	return s.db.UnseenIn(u.Username, keep, limit)
}

// SeeQueue marks seen every note UnseenQueue lists for the same engs (the
// inbox's Mark all read).
func (s *Store) SeeQueue(u config.User, engs []string) error {
	if s.db == nil {
		return ErrNoDB
	}
	keep, err := s.seenEngs(u, engs)
	if err != nil {
		return err
	}
	return s.db.SeeUnseenIn(u.Username, keep)
}

// seenEngs are those of engs that u may see.
func (s *Store) seenEngs(u config.User, engs []string) ([]string, error) {
	vis, err := s.Visible(u)
	if err != nil {
		return nil, err
	}
	var keep []string
	for _, e := range engs {
		if ValidID(e) && vis.Has(e) {
			keep = append(keep, e)
		}
	}
	return keep, nil
}

// UnseenCount is how many of eng's notes have something new to u.
func (s *Store) UnseenCount(u config.User, eng string) (int, error) {
	if s.db == nil {
		return 0, nil
	}
	return s.db.UnseenCount(u.Username, eng)
}
