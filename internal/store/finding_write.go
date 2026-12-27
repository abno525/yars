package store

import (
	"errors"
	"fmt"
	"io/fs"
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
	ref, err := s.createLocked(engID, title, a, build)
	if err != nil {
		return ref, err
	}
	// told once the engagement lock is released: subscribers may read it
	ev := createdEvent(a.Name, ref)
	ev.Token = a.Token
	s.Emit(ev)
	return ref, nil
}

// createLocked writes and commits the new finding under the engagement lock.
func (s *Store) createLocked(engID, title string, a gitrepo.Author, build func(id string) (*finding.Finding, error)) (FindingRef, error) {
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
	num, err := s.nextNumber(engID)
	if err != nil {
		return FindingRef{}, err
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
	return FindingRef{EngID: engID, Dir: dir, F: f}, nil
}

// UpdateSection replaces one section's body and commits. If base is non-empty
// it must equal BodyHash of the section's current body, else ErrConflict.
func (s *Store) UpdateSection(engID, dir, section, body, base string, a Actor) error {
	return s.editPart(engID, dir, SectionEdit{Name: section, Body: body, Base: base}, a)
}

// findingEdit is a change of the finding dir of eng, made by writeFinding.
type findingEdit struct {
	eng, dir string
	by       gitrepo.Author
	// archived writes into an archived engagement too (a structure rename keeps
	// every finding readable), and into the old copy of a move that waits for
	// its end, which deletes it.
	archived bool
	// files decides what to write, under the engagement's lock: files of the
	// engagement (data-dir paths; the finding's own among them when it changed)
	// and the commit's message. before is the finding's file as read. No files:
	// nothing to write.
	files func(ref FindingRef, before []byte) (map[string][]byte, string, error)
	// intent (may be nil) says what then will write, so it can be journaled
	// before the commit (journal).
	intent func() *db.Intent
	// then (may be nil) runs once the commit is made, still under the lock and
	// before the pages hear of it, with the file's ApprovalHash before and
	// after. The commit stands when it fails.
	then func(ref FindingRef, oldHash, newHash string) error
	// undo (may be nil) runs under the lock when no commit was reported, files
	// refused or never called included. git can report an error for a commit
	// that stands (a timeout): an undo that removes something asks HEAD first
	// (dropNewBytes).
	undo func()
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

// writeFinding makes the change e under its engagement's lock as one commit
// "<ID>: <msg>". It returns the finding as it is then, and the
// finding.updated event once the commit was made: the caller emits it, as the
// lock is released by then and subscribers may read the engagement.
func (s *Store) writeFinding(e findingEdit) (FindingRef, Event, error) {
	if !ValidID(e.eng) {
		return FindingRef{}, Event{}, ErrNotFound
	}
	l := s.engLock(e.eng)
	l.Lock()
	defer l.Unlock()
	committed := false
	defer func() { // before the unlock
		if e.undo != nil && !committed {
			e.undo()
		}
	}()
	if err := s.writable(e.eng); err != nil && !(e.archived && errors.Is(err, ErrArchived)) { // under the lock, as Archive
		return FindingRef{}, Event{}, err
	}
	head0, _ := s.freshHead(e.eng)
	ref, before, err := s.read(e.eng, e.dir, nil)
	if err != nil {
		return ref, Event{}, err
	}
	fid := ref.F.Meta.ID
	if !e.archived {
		if err := s.notMoving(e.eng, fid); err != nil { // before files, which can put evidence in place
			return ref, Event{}, err
		}
	}
	files, msg, err := e.files(ref, before)
	if err != nil || len(files) == 0 {
		return ref, Event{}, err
	}
	if err := s.unmoved(e.eng, head0); err != nil {
		return ref, Event{}, err
	}
	fp := findingPath(e.eng, ref.Dir)
	oldHash := ApprovalHash(before)
	newHash := oldHash
	if files[fp] != nil {
		newHash = ApprovalHash(files[fp])
	}
	prev, made, err := s.writeFiles(files)
	if err != nil {
		return ref, Event{}, err
	}
	// what the database gets for this commit is settled before it, so a stop
	// between the two leaves nothing approved or signed off that was not
	var in *db.Intent
	if e.intent != nil {
		in = e.intent()
	}
	unjournal, err := s.journal(in, e.eng, fid, oldHash, newHash)
	if err != nil {
		s.restore(prev, made)
		return ref, Event{}, err
	}
	ended, err := s.endOwnDismissals(e.eng, fid, before, files[fp])
	if err != nil {
		unjournal()
		s.restore(prev, made)
		return ref, Event{}, err
	}
	// An attachment change of a finding in verification: its sign-offs go
	// first, as a text change's do. ref.Full is the text as it was read
	// under this lock, the one they were given for.
	attach := false
	for p := range files {
		attach = attach || (p != fp && ref.F.Meta.Status == "verification")
	}
	var voided []string
	var signed []db.Reviewer
	if attach {
		if voided, signed, err = takeSignOffs(s.db, e.eng, fid, ref.Full); err != nil {
			s.putBackDismissals(e.eng, fid, ended)
			unjournal()
			s.restore(prev, made)
			return ref, Event{}, err
		}
	}
	if err := s.commit(prev, fid+": "+msg, e.by, ""); err != nil {
		for _, d := range made {
			s.root.RemoveAll(d)
		}
		unjournal()
		if berr := putBackSignOffs(s.db, e.eng, fid, signed); berr != nil {
			s.Log().Error("the sign-offs dropped for a commit that failed are not put back", "eng", e.eng, "finding", LogID(fid), "err", berr)
		}
		s.putBackDismissals(e.eng, fid, ended)
		return ref, Event{}, err
	}
	committed = true
	for _, d := range ended { // the row's place is not stored with its dismissal
		s.audit(e.by.Name, "check.restore", e.eng+"/"+fid, d.Rule+" · "+d.Level+" · "+dismissedBy(d))
	}
	if s.afterCommit != nil {
		s.afterCommit()
	}
	defer s.notify(Change{Eng: e.eng, Fid: fid, Kind: ChangeContent}) // last: the pages read what then wrote
	ev := filesEvent(e.by.Name, ref, fp, prev, files)
	ev.Token = e.by.Token
	var terr error
	if e.then != nil {
		terr = e.then(ref, oldHash, newHash)
	}
	// after then: a rename has moved the sign-offs to the new content by now,
	// so it voids none. With attachments the ones dropped for them are all: the
	// old text is ref.Full.
	if !attach && oldHash != newHash {
		voided = voidedBy(s.db, e.eng, fid, oldHash)
	}
	ev.Voided = voided
	return ref, ev, terr
}

// errNothingToWrite is fn's answer to mutate when it leaves the finding as it
// is: no commit, no event, no error. "" as the message is not enough: the
// finding as read can differ from its file already (CleanTitle).
var errNothingToWrite = errors.New("nothing to write")

// mutate is writeFinding for a change of the finding's text alone: e.files is
// fn, which changes f and returns the commit's message. No commit is made when
// the file stays as it is.
func (s *Store) mutate(e findingEdit, fn func(f *finding.Finding) (string, error)) (Event, error) {
	e.files = func(ref FindingRef, before []byte) (map[string][]byte, string, error) {
		old, _ := finding.Parse(before)
		msg, err := fn(ref.F)
		if errors.Is(err, errNothingToWrite) {
			return nil, "", nil
		}
		if err != nil {
			return nil, "", err
		}
		after := ref.F.Bytes()
		// unchanged, or changed only into the canonical layout of what it was
		// (the spacing of a file written by hand): no write, and its sign-offs still count
		if string(before) == string(after) || (old != nil && string(old.Bytes()) == string(after)) {
			return nil, "", nil
		}
		return map[string][]byte{findingPath(e.eng, ref.Dir): after}, msg, nil
	}
	_, ev, err := s.writeFinding(e)
	return ev, err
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
// is locked to it, or was closed since its editor was opened (ClosedSince). A
// git author is asked nothing (Actor).
func (s *Store) mayEdit(who Actor, eng string, m finding.Meta) error {
	if err := s.onTeam(who, eng); err != nil {
		return err
	}
	u, ok := s.actorIn(who, eng)
	if !ok {
		return nil
	}
	if err := ClosedSince(u.Opened, m); err != nil {
		return err
	}
	if !workflow.CanEdit(u, m) {
		return &workflow.Denied{Reason: "this finding is " + m.Status + "; only a director or a lead can edit it"}
	}
	return nil
}

// ClosedSince refuses what an editor sends that was opened when the finding was
// opened, its status then, once the finding is approved, completed, withdrawn
// or merged since: whoever typed it does not know. What is opened on a closed
// finding is meant for it, and opened is "" when no editor sends it.
func ClosedSince(opened string, m finding.Meta) error {
	if was := closedAs(opened); was < 0 || closedAs(m.Status) <= was {
		return nil
	}
	if into := MergedInto(m); into != "" {
		return &workflow.Denied{Reason: "not saved: " + m.ID + " was merged into " + into}
	}
	return &workflow.Denied{Reason: "not saved: " + m.ID + " is " + m.Status + " now"}
}

// closedAs is how closed a finding in status is: 0 open, 1 approved or
// completed (reported too), 2 withdrawn; -1 for a word that is no status.
func closedAs(status string) int {
	switch status {
	case "draft", "verification":
		return 0
	case "complete", "reported":
		return 1
	case workflow.Withdrawn:
		return 2
	}
	return -1
}

// MergedInto is the ID of the finding that m was merged into, as Merge withdrew
// it: a duplicate with its reason. "" for any other finding, and for one that
// was merged before a withdrawal had a type.
func MergedInto(m finding.Meta) string {
	w := m.Withdrawn
	if m.Status != workflow.Withdrawn || w == nil || w.DuplicateOf == "" || w.Reason != "merged into "+w.DuplicateOf {
		return ""
	}
	return w.DuplicateOf
}

// mutateContent is mutate for content edits by who, refused once the finding
// is locked. Clearances need no reset: they are bound to the content hash,
// so any change of the text voids them (attachments: takeSignOffs).
func (s *Store) mutateContent(engID, dir string, who Actor, fn func(f *finding.Finding) (string, error)) error {
	// the status as read, kept apart from f, which fn changes (a
	// front-matter edit, SetMeta, builds the meta again and carries the
	// workflow state over)
	status := ""
	ev, err := s.mutate(findingEdit{eng: engID, dir: dir, by: who.GitAuthor(),
		intent: func() *db.Intent { return carryIntent(status) },
		then: func(ref FindingRef, oldHash, newHash string) error {
			ref.F.Meta.Status = status
			return s.carryApproval(ref, oldHash, newHash)
		},
	}, func(f *finding.Finding) (string, error) {
		status = f.Meta.Status
		if err := s.mayEdit(who, engID, f.Meta); err != nil {
			return "", err
		}
		return fn(f)
	})
	if ev.Kind != "" {
		s.Emit(ev)
	}
	return err
}

// carryIntent is the journal row of an edit of a finding that had status when
// it was read: only an approved one carries anything (carryApproval).
func carryIntent(status string) *db.Intent {
	if status != "complete" && status != "reported" {
		return nil
	}
	return &db.Intent{Kind: db.IntentCarry}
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
// (ApprovalHash values) when the finding was approved for oldHash. Only after
// the change is in. The finding's journal row, if it has one, goes in the same
// transaction: this is the write it stood for.
func carryApprovalDB(d *db.DB, eng, fid, oldHash, newHash string) error {
	if d == nil {
		return nil
	}
	return d.TxFor(eng, func(tx *db.Tx) error {
		if err := tx.DropIntent(eng, fid); err != nil {
			return err
		}
		_, err := carryApprovalTx(tx, eng, fid, oldHash, newHash)
		return err
	})
}

// carryApprovalTx is the write itself, which the start after a stop makes too
// (replay). It says whether there was an approval to carry: one that still
// counts for oldHash.
func carryApprovalTx(tx *db.Tx, eng, fid, oldHash, newHash string) (bool, error) {
	st, err := tx.State(eng, fid)
	if err != nil || !Approved(st, oldHash) || st.ApprovedHash == "" {
		return false, err
	}
	st.ApprovedHash = newHash
	return true, tx.PutState(eng, fid, st)
}

// signedOff reports whether st is in verification with a sign-off given.
func signedOff(st db.State) bool {
	return st.Status == "verification" && slices.ContainsFunc(st.Reviewers, func(r db.Reviewer) bool { return r.ClearedHash != "" })
}

// takeSignOffs drops the sign-offs of eng/fid while it is in verification, for
// a change of its attachments: a sign-off covers them too, but is bound to
// finding.md's hash, which they leave as it is. A complete or reported finding
// keeps its own.
//
// voided are the reviewers whose sign-off still counted: the ones bound to one
// of hashes, the ApprovalHash values of finding.md as it was signed off. A
// sign-off an earlier text edit voided is dropped too (the edit wrote no
// state) but not named: its reviewer was told then. prior are the reviewers as
// they were (nil when nothing was dropped), for putBackSignOffs.
//
// It goes before the commit of the change: a stop between the two then leaves
// no sign-off standing for files the reviewers never saw.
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

// changeFiles loads a finding under its engagement's lock, lets fn decide
// which files of the engagement to write (data-dir paths; the finding's
// own file included when it changed; nil removes one), and commits them as one commit
// "<ID>: <msg>". A config.User must be allowed to edit the finding.
func (s *Store) changeFiles(engID, dir string, who Actor, fn func(ref FindingRef) (map[string][]byte, string, error)) (FindingRef, error) {
	return s.changeFilesThen(engID, dir, who, fn, nil, nil)
}

// changeFilesThen is changeFiles; after, when set, runs once the commit is
// made, still under the lock and before the pages hear of the change (a
// failure there is logged: the commit stands). undo is findingEdit's.
func (s *Store) changeFilesThen(engID, dir string, who Actor, fn func(ref FindingRef) (map[string][]byte, string, error), after func(ref FindingRef) error, undo func()) (FindingRef, error) {
	carry := false // the text changes, so a director's edit of an approved finding keeps its approval
	status := ""
	ref, ev, err := s.writeFinding(findingEdit{eng: engID, dir: dir, by: who.GitAuthor(), undo: undo,
		files: func(ref FindingRef, _ []byte) (map[string][]byte, string, error) {
			if err := s.mayEdit(who, engID, ref.F.Meta); err != nil {
				return nil, "", err
			}
			files, msg, err := fn(ref)
			carry, status = files[findingPath(engID, ref.Dir)] != nil, ref.F.Meta.Status
			return files, msg, err
		},
		intent: func() *db.Intent {
			if !carry {
				return nil
			}
			return carryIntent(status)
		},
		then: func(ref FindingRef, oldHash, newHash string) error {
			if after != nil {
				if err := after(ref); err != nil {
					s.Log().Error("after a finding's commit", "eng", engID, "finding", ref.F.Meta.ID, "err", err)
				}
			}
			if !carry {
				return nil
			}
			return s.carryApproval(ref, oldHash, newHash)
		},
	})
	if ev.Kind != "" {
		s.Emit(ev)
	}
	return ref, err
}

// writeFiles writes files (nil: removes the file), making their folders, and
// returns what they held before (nil = did not exist) and the folders it made.
// When one of them fails, all are as they were.
func (s *Store) writeFiles(files map[string][]byte) (prev map[string][]byte, made []string, err error) {
	prev = map[string][]byte{}
	defer func() {
		if err != nil {
			s.restore(prev, made)
		}
	}()
	for p, b := range files {
		old, err := s.readFile(p)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return prev, made, err
		}
		prev[p] = old
		if b == nil {
			if err := s.root.Remove(p); err != nil {
				return prev, made, err
			}
			continue
		}
		if dirp := path.Dir(p); old == nil {
			if _, err := s.root.Lstat(dirp); err != nil {
				if err := s.root.MkdirAll(dirp, 0o700); err != nil {
					return prev, made, err
				}
				made = append(made, dirp)
			}
		}
		if err := s.writeFile(p, b); err != nil {
			return prev, made, err
		}
	}
	return prev, made, nil
}

// restore puts back files written before a failure (nil = did not exist)
// and removes folders made for them.
func (s *Store) restore(prev map[string][]byte, made []string) {
	for p, b := range prev {
		if b == nil {
			s.root.Remove(p)
		} else {
			s.writeFile(p, b)
		}
	}
	for _, d := range made {
		s.root.RemoveAll(d)
	}
}
