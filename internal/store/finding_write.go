package store

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/workflow"
)

// CheckTitle accepts a finding title: one line of 1–200 characters once
// trimmed.
func CheckTitle(title string) error {
	title = strings.TrimSpace(title)
	breaks := strings.ContainsFunc(title, func(r rune) bool {
		// line breaks, line/paragraph separators and terminal controls
		return (unicode.IsControl(r) && r != '\t') || r == ' ' || r == ' '
	})
	if title == "" || breaks || len([]rune(title)) > 200 {
		return fmt.Errorf("%w: the title must be one line of 1–200 characters", ErrInvalidValue)
	}
	return nil
}

// CleanTitle is a title as stored: trimmed, without bidi control characters
// (an override would show "exe.png" for "gnp.exe").
func CleanTitle(title string) string {
	title = strings.Map(func(r rune) rune {
		switch {
		case r >= '‪' && r <= '‮', r >= '⁦' && r <= '⁩', r == '‎', r == '‏', r == '؜':
			return -1
		}
		return r
	}, title)
	return strings.TrimSpace(title)
}

// UpdateTitle changes a finding's title (single line, 1–200 characters).
func (s *Store) UpdateTitle(engID, dir, title string, a Actor) error {
	_, err := s.UpdateTitleFrom(engID, dir, title, "", a)
	return err
}

// TitleHash identifies the stored title for optimistic concurrency.
func TitleHash(m finding.Meta) string { return RowHash(m.Title) }

// UpdateTitleFrom is UpdateTitle for a title written over the one read with
// base (TitleHash): a title changed since is ErrConflict, checked under the
// engagement's lock. base "" is not checked. It returns the base of the
// title as stored.
func (s *Store) UpdateTitleFrom(engID, dir, title, base string, a Actor) (string, error) {
	e := TitleEdit{Title: title, Base: base}
	if err := e.check(s); err != nil {
		return "", err
	}
	next := ""
	err := s.mutateContent(engID, dir, a, func(f *finding.Finding) (string, error) {
		msg, err := e.apply(s, f)
		if err != nil {
			return "", err
		}
		next = TitleHash(f.Meta)
		return msg, nil
	})
	return next, err
}

var numRe = regexp.MustCompile(`^F-(\d+)`)

func Slug(title string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(title) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 40 {
		out = strings.Trim(out[:40], "-")
	}
	if out == "" {
		out = "finding"
	}
	return out
}

func (s *Store) CreateFinding(engID, title string, a gitrepo.Author) (FindingRef, error) {
	title = CleanTitle(title)
	sections := s.Config().Sections
	return s.createFinding(engID, title, a, func(id string) (*finding.Finding, error) {
		return finding.New(id, strings.TrimSpace(title), a.Name, sections), nil
	})
}

// createFinding adds a finding with the next free number; build makes its
// file from that id.
func (s *Store) createFinding(engID, title string, a gitrepo.Author, build func(id string) (*finding.Finding, error)) (FindingRef, error) {
	var ref FindingRef
	var err error
	if s.db == nil && s.NumberFrom != nil {
		ref, err = s.createAsked(engID, title, a, build)
	} else {
		ref, err = s.createLocked(engID, title, a, 0, build)
	}
	if err != nil {
		return ref, err
	}
	// told once the engagement lock is released: subscribers may read it
	ev := createdEvent(a.Name, ref)
	ev.Token = a.Token
	s.Emit(ev)
	return ref, nil
}

// maxAsks is how often createAsked asks for a number while the clone has a
// finding under each one that comes.
const maxAsks = 5

// errNumberTaken: the engagement has a finding under the number given.
var errNumberTaken = errors.New("the number is taken")

// createAsked is createLocked in a clone, under a number of the server's
// (NumberFrom). It asks before the engagement's lock is taken: the answer can
// take seconds. A number the clone has already, for a finding made offline,
// is asked for again; without an answer the clone's next one is taken.
func (s *Store) createAsked(engID, title string, a gitrepo.Author, build func(id string) (*finding.Finding, error)) (FindingRef, error) {
	// a finding that is not made spends no number
	if err := CheckTitle(title); err != nil {
		return FindingRef{}, err
	}
	if _, err := s.Engagement(engID); err != nil {
		return FindingRef{}, err
	}
	for range maxAsks {
		num, err := s.NumberFrom(engID)
		if err != nil {
			s.Log().Warn("create: no finding number from the server, the clone's next one is taken", "eng", engID, "err", err)
			break
		}
		ref, err := s.createLocked(engID, title, a, num, build)
		if !errors.Is(err, errNumberTaken) {
			return ref, err
		}
	}
	return s.createLocked(engID, title, a, 0, build)
}

// createLocked writes and commits the new finding under the engagement lock,
// with number num, or the next free one when num is 0.
func (s *Store) createLocked(engID, title string, a gitrepo.Author, num int, build func(id string) (*finding.Finding, error)) (FindingRef, error) {
	if err := CheckTitle(title); err != nil {
		return FindingRef{}, err
	}
	if _, err := s.Engagement(engID); err != nil {
		return FindingRef{}, err
	}
	l := s.engLock(engID)
	l.Lock()
	defer l.Unlock()
	if err := s.writable(engID); err != nil { // under the lock, as Archive
		return FindingRef{}, err
	}
	fdir := path.Join(engDir(engID), "findings")
	local := s.db == nil && num == 0
	if num == 0 {
		next, err := s.nextNumbers(engID, 1)
		if err != nil {
			return FindingRef{}, err
		}
		num = next[0]
	} else if taken, err := s.folderNumbers(engID); err != nil {
		return FindingRef{}, err
	} else if taken[num] {
		return FindingRef{}, errNumberTaken
	}
	id := numberID(num)
	dir := id + "-" + Slug(title)
	f, err := build(id)
	if err != nil {
		return FindingRef{}, err
	}
	if err := s.root.MkdirAll(path.Join(fdir, dir), 0o700); err != nil {
		return FindingRef{}, err
	}
	rel := findingPath(engID, dir)
	if err := s.writeFile(rel, f.Bytes()); err != nil {
		s.root.RemoveAll(path.Join(fdir, dir)) // an empty folder would hold its number
		return FindingRef{}, err
	}
	if err := s.commit(map[string][]byte{rel: nil}, id+": create", a, path.Join(fdir, dir)); err != nil {
		return FindingRef{}, err
	}
	return FindingRef{EngID: engID, Dir: dir, F: f, LocalNumber: local}, nil
}

// UpdateSection replaces one section's body and commits. If base is non-empty
// it must equal BodyHash of the section's current body, else ErrConflict.
func (s *Store) UpdateSection(engID, dir, section, body, base string, a Actor) error {
	return s.editPart(engID, dir, SectionEdit{Name: section, Body: body, Base: base}, a)
}

// mutateThen loads a finding, applies fn, and commits the result as one
// commit "<ID>: <msg>". No commit is made when the file is unchanged. then
// (may be nil) runs after the commit, still under the engagement's lock,
// with the file's ApprovalHash before and after. intent (may be nil) says
// what then will write, so it can be journaled before the commit (journal).
func (s *Store) mutateThen(engID, dir string, a gitrepo.Author, fn func(f *finding.Finding) (string, error), intent func() *db.Intent, then func(ref FindingRef, oldHash, newHash string) error) error {
	ev, err := s.mutateLocked(engID, dir, a, fn, intent, then)
	if ev.Kind != "" {
		// told once the engagement lock is released: subscribers may read it
		s.Emit(ev)
	}
	return err
}

// mutateLocked does mutateThen's work under the lock and returns the
// finding.updated event once a commit was made.
func (s *Store) mutateLocked(engID, dir string, a gitrepo.Author, fn func(f *finding.Finding) (string, error), intent func() *db.Intent, then func(ref FindingRef, oldHash, newHash string) error) (Event, error) {
	return s.mutateLockedIn(engID, dir, a, fn, intent, then, false)
}

// journal puts down, before a finding's commit, the database write that
// follows it: in (nil: the commit has none) with the file's digests before
// and after. A stop between the commit and the write then leaves a row the
// next start replays (Recover). The write removes the row in its own
// transaction; the returned func removes it when the commit fails.
func (s *Store) journal(in *db.Intent, eng, fid, oldHash, newHash string) (undo func(), err error) {
	if in == nil || s.db == nil {
		return func() {}, nil
	}
	in.Eng, in.Fid, in.Old, in.New = eng, fid, oldHash, newHash
	if err := s.db.PutIntent(*in); err != nil {
		return nil, err
	}
	return func() {
		if err := s.db.DropIntent(eng, fid); err != nil {
			s.Log().Error("journal: the row of a commit that failed is not removed", "eng", eng, "finding", LogID(fid), "err", err)
		}
	}, nil
}

// errNothingToWrite is fn's answer to mutateLockedIn when it leaves the
// finding as it is: no commit, no event, no error. "" as the message is not
// enough: the finding as read can differ from its file already (CleanTitle).
var errNothingToWrite = errors.New("nothing to write")

// mutateLockedIn is mutateLocked; with archived set it writes into an
// archived engagement too (a structure rename keeps every finding readable),
// and into the old copy of a move that waits for its end, which deletes it.
func (s *Store) mutateLockedIn(engID, dir string, a gitrepo.Author, fn func(f *finding.Finding) (string, error), intent func() *db.Intent, then func(ref FindingRef, oldHash, newHash string) error, archived bool) (Event, error) {
	if !ValidID(engID) {
		return Event{}, ErrNotFound
	}
	l := s.engLock(engID)
	l.Lock()
	defer l.Unlock()
	if err := s.writable(engID); err != nil && !(archived && errors.Is(err, ErrArchived)) { // under the lock, as Archive
		return Event{}, err
	}
	head0, _ := s.freshHead(engID)
	ref, before, err := s.read(engID, dir, nil)
	if err != nil {
		return Event{}, err
	}
	if !archived {
		if err := s.notMoving(engID, ref.F.Meta.ID); err != nil {
			return Event{}, err
		}
	}
	old, _ := finding.Parse(before)
	msg, err := fn(ref.F)
	if errors.Is(err, errNothingToWrite) {
		return Event{}, nil
	}
	if err != nil {
		return Event{}, err
	}
	after := ref.F.Bytes()
	// unchanged, or changed only into the canonical layout of what it was
	// (a pushed file's own spacing): no write, and its sign-offs still count
	if string(before) == string(after) || (old != nil && string(old.Bytes()) == string(after)) {
		return Event{}, nil
	}
	if err := s.unmoved(engID, head0); err != nil {
		return Event{}, err
	}
	rel := findingPath(engID, ref.Dir)
	oldHash, newHash := ApprovalHash(before), ApprovalHash(after)
	var in *db.Intent
	if intent != nil {
		in = intent()
	}
	unjournal, err := s.journal(in, engID, ref.F.Meta.ID, oldHash, newHash)
	if err != nil {
		return Event{}, err
	}
	if err := s.writeFile(rel, after); err != nil {
		unjournal()
		return Event{}, err
	}
	if err := s.commit(map[string][]byte{rel: before}, ref.F.Meta.ID+": "+msg, a, ""); err != nil {
		unjournal()
		return Event{}, err
	}
	if s.afterCommit != nil {
		s.afterCommit()
	}
	defer s.notify(Change{Eng: engID, Fid: ref.F.Meta.ID, Kind: ChangeContent})
	ev := updatedEvent(a.Name, ref, old, false)
	ev.Token = a.Token
	var terr error
	if then != nil {
		terr = then(ref, oldHash, newHash)
	}
	// after then: a rename has moved the sign-offs to the new content by now,
	// so it voids none
	if oldHash != newHash {
		ev.Voided = voidedBy(s.db, engID, ref.F.Meta.ID, oldHash)
	}
	return ev, terr
}

// voidedBy lists the reviewers of eng/fid whose sign-off is for the content
// oldHash while the finding is in verification: the ones a change of that
// content voided. It is read under the engagement's lock, right after the
// change. A later change voids nobody again: the stored sign-off is for the
// content before the first one.
func voidedBy(d *db.DB, eng, fid, oldHash string) []string {
	if d == nil {
		return nil
	}
	st, err := d.State(eng, fid)
	if err != nil || st.Status != "verification" {
		return nil
	}
	var out []string
	for _, r := range st.Reviewers {
		if r.ClearedHash != "" && boundTo(r.ClearedHash, oldHash) {
			out = append(out, r.Name)
		}
	}
	return out
}

// mayEdit refuses who an edit of the finding m of eng: ErrNotFound for an
// account that is not on the team (onTeam), a *workflow.Denied once the finding
// is locked to it. A git author is asked nothing (Actor).
func (s *Store) mayEdit(who Actor, eng string, m finding.Meta) error {
	if err := s.onTeam(who, eng); err != nil {
		return err
	}
	if u, ok := s.actorIn(who, eng); ok && !workflow.CanEdit(u, m) {
		return &workflow.Denied{Reason: "this finding is " + m.Status + "; only a director or a lead can edit it"}
	}
	return nil
}

// mutateContent is mutate for content edits by u, refused once the finding
// is locked. Clearances need no reset: they are bound to the content hash,
// so any change of the text voids them (attachments: dropSignOffs).
func (s *Store) mutateContent(engID, dir string, who Actor, fn func(f *finding.Finding) (string, error)) error {
	// the status as read, kept apart from f, which fn changes (a
	// front-matter edit, SetMeta, builds the meta again and carries the
	// workflow state over)
	status := ""
	return s.mutateThen(engID, dir, who.GitAuthor(), func(f *finding.Finding) (string, error) {
		status = f.Meta.Status
		if err := s.mayEdit(who, engID, f.Meta); err != nil {
			return "", err
		}
		return fn(f)
	}, func() *db.Intent {
		// only an edit of an approved finding carries anything
		if status != "complete" && status != "reported" {
			return nil
		}
		return &db.Intent{Kind: db.IntentCarry}
	}, func(ref FindingRef, oldHash, newHash string) error {
		ref.F.Meta.Status = status
		return s.carryApproval(ref, oldHash, newHash)
	})
}

// carryApproval moves an approval to the new content after an edit of a
// complete or reported finding (allowed for directors only), so the edit
// doesn't send it back to verification. Only an edit of a finding that was
// approved when it was read carries: an approval that raced an edit of an
// open finding stays bound to the content it was given for.
func (s *Store) carryApproval(ref FindingRef, oldHash, newHash string) error {
	if st := ref.F.Meta.Status; st != "complete" && st != "reported" {
		return nil
	}
	return carryApprovalDB(s.db, ref.EngID, ref.F.Meta.ID, oldHash, newHash)
}

// carryApprovalDB moves the approval of eng/fid from oldHash to newHash
// (ApprovalHash values) when the finding was approved for oldHash. Only after the change is in: a
// director's commit through YARS, or a push once it landed (ReceivePush),
// never from the hook. The finding's journal row, if it has one, goes in the
// same transaction: this is the write it stood for.
func carryApprovalDB(d *db.DB, eng, fid, oldHash, newHash string) error {
	if d == nil {
		return nil
	}
	return d.TxFor(eng, func(tx *db.Tx) error {
		if err := tx.DropIntent(eng, fid); err != nil {
			return err
		}
		st, err := tx.State(eng, fid)
		if err != nil || !Approved(st, oldHash) || st.ApprovedHash == "" {
			return err
		}
		st.ApprovedHash = newHash
		return tx.PutState(eng, fid, st)
	})
}

// signedOff reports whether st is in verification with a sign-off given.
func signedOff(st db.State) bool {
	return st.Status == "verification" && slices.ContainsFunc(st.Reviewers, func(r db.Reviewer) bool { return r.ClearedHash != "" })
}

// dropSignOffs drops the sign-offs of eng/fid while it is in verification
// (used after a change to its attachments, through YARS or by push): a
// sign-off covers them too, but is bound to finding.md's hash, which they
// leave as it is. A complete or reported finding keeps its own. It returns
// the reviewers whose sign-off still counted: the ones bound to one of
// hashes, the ApprovalHash values of finding.md as it was signed off. A
// sign-off an earlier text edit voided is dropped too (the edit wrote no
// state) but not named: its reviewer was told then.
func dropSignOffs(d *db.DB, eng, fid string, hashes ...string) ([]string, error) {
	voided, _, err := takeSignOffs(d, eng, fid, hashes...)
	return voided, err
}

// takeSignOffs is dropSignOffs that also returns the reviewers as they were
// (nil when nothing was dropped), for putBackSignOffs. An attachment change
// through YARS takes the sign-offs before its commit: a stop between the two
// then leaves no sign-off standing for files the reviewers never saw.
func takeSignOffs(d *db.DB, eng, fid string, hashes ...string) (voided []string, prior []db.Reviewer, err error) {
	if d == nil {
		return nil, nil, nil
	}
	err = d.TxFor(eng, func(tx *db.Tx) error {
		voided, prior = nil, nil
		st, err := tx.State(eng, fid)
		if err != nil || !signedOff(st) {
			return err
		}
		prior = slices.Clone(st.Reviewers)
		for i := range st.Reviewers {
			if c := st.Reviewers[i].ClearedHash; c != "" && slices.ContainsFunc(hashes, func(h string) bool { return boundTo(c, h) }) {
				voided = append(voided, st.Reviewers[i].Name)
			}
			st.Reviewers[i].ClearedHash = ""
		}
		return tx.PutState(eng, fid, st)
	})
	if err != nil {
		return nil, nil, err
	}
	return voided, prior, nil
}

// putBackSignOffs gives back the sign-offs takeSignOffs dropped, after the
// commit they were dropped for failed: to each reviewer who is still on the
// list of the finding, while it is still in verification, and who has not
// signed off again since (a workflow step takes no repository lock).
func putBackSignOffs(d *db.DB, eng, fid string, prior []db.Reviewer) error {
	if d == nil || len(prior) == 0 {
		return nil
	}
	return d.TxFor(eng, func(tx *db.Tx) error {
		st, err := tx.State(eng, fid)
		if err != nil || st.Status != "verification" {
			return err
		}
		back := false
		for i, r := range st.Reviewers {
			if r.ClearedHash != "" {
				continue
			}
			for _, p := range prior {
				if p.Name == r.Name && p.ClearedHash != "" {
					st.Reviewers[i].ClearedHash, back = p.ClearedHash, true
				}
			}
		}
		if !back {
			return nil
		}
		return tx.PutState(eng, fid, st)
	})
}
