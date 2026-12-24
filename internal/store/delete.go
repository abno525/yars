package store

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// The deletion of an engagement, in the order that lets a stop at any moment
// be finished or undone at the next start (FinishDeletes):
//
//  1. its folder gets another name (DeletedPrefix), synced to the disk
//  2. one durable transaction writes the record, deletes the rows and writes
//     the audit line (db.DeleteEngagement): the point of no return
//  3. its pointer and .gitmodules section leave the main repo
//  4. the folder, the evidence and the issued reports are removed
//  5. rows that came late go, and the record says finished
//
// A folder set aside without a record was not deleted and goes back. Nothing
// is removed from the disk before the record is there.

// DeletedPrefix starts the name a deleted engagement's folder has until it is
// removed. No engagement ID starts with a dot (ValidID), so no list, page,
// push, export or pointer sync sees it.
const DeletedPrefix = ".deleted-"

// asideDir is the data-dir path of engagement id's folder while it is deleted.
func asideDir(id string) string { return path.Join("engagements", DeletedPrefix+id) }

var (
	// ErrNotArchived: only an archived engagement is deleted.
	ErrNotArchived = errors.New("archive the engagement first")
	// ErrArchivedAgain: the engagement was reopened and archived again after
	// the archive the caller saw.
	ErrArchivedAgain = errors.New("the engagement was archived again since")
)

// Holdings is what a deletion takes with it, in numbers.
type Holdings struct {
	Findings    int            // the unreadable ones too
	Shown       map[string]int // the readable ones by the status the pages show
	Attachments int
	Bytes       int64 // as the finding pages list them: purged files are 0, one on two findings counts twice
	Issued      int   // issued report versions
}

// Holdings counts what eng holds.
func (s *Store) Holdings(eng string) (Holdings, error) {
	h := Holdings{Shown: map[string]int{}}
	if s.db == nil {
		return h, ErrNoDB
	}
	dirs, err := s.FindingDirs(eng)
	if err != nil {
		return h, err
	}
	h.Findings = len(dirs)
	refs, err := s.ListFindings(eng)
	if err != nil {
		return h, err
	}
	for _, ref := range refs {
		h.Shown[workflow.Shown(ref.F.Meta)]++
		as, err := s.AttachmentsOf(ref)
		if err != nil {
			return h, err
		}
		h.Attachments += len(as)
		for _, a := range as {
			if !a.Purged {
				h.Bytes += a.Size
			}
		}
	}
	is, err := s.db.Issues(eng)
	h.Issued = len(is)
	return h, err
}

// line is h in the audit log; head is the engagement's last commit.
func (h Holdings) line(head string) string {
	count := func(n int, what string) string {
		if n == 1 {
			return "1 " + what
		}
		return fmt.Sprintf("%d %ss", n, what)
	}
	out := []string{count(h.Findings, "finding"), count(h.Attachments, "attachment"),
		fmt.Sprintf("%.1f MB", float64(h.Bytes)/(1<<20)), count(h.Issued, "issued report")}
	if len(head) >= 7 {
		out = append(out, "last commit "+head[:7])
	}
	return strings.Join(out, " · ")
}

// DirectRetests are the retests made from eng itself.
func (s *Store) DirectRetests(eng string) ([]Engagement, error) {
	engs, err := s.ListEngagements()
	return slices.DeleteFunc(engs, func(e Engagement) bool { return e.Type != "retest" || e.Source != eng }), err
}

// DeleteEngagement deletes eng for good: its repository, evidence, issued
// reports and rows (directors only). It must be archived, since the time at
// (EngMeta's ArchivedAt, as the page showed it). who is the account as it is
// now: it is asked under the engagement's lock, which a push or an export can
// hold for minutes. A nil answer means it is deleted, also when a file could
// not be removed yet: FinishDeletes tries that again.
func (s *Store) DeleteEngagement(eng, at string, who func() (config.User, error)) error {
	return s.deleteEngagement(eng, at, func() (string, int64, error) {
		u, err := who()
		if err != nil {
			return "", 0, err
		}
		u.EngRole = "" // nothing brings it back: a lead of it may not
		if !workflow.AtLeast(u, "director") {
			return "", 0, &workflow.Denied{Reason: "only a director can delete an engagement"}
		}
		return u.Username, u.Token, nil
	})
}

// deleteEngagement is DeleteEngagement with who may in who: it answers the
// name for the record and the audit log, and the token it came through.
func (s *Store) deleteEngagement(eng, at string, who func() (by string, token int64, err error)) error {
	if s.db == nil {
		return ErrNoDB
	}
	if s.rootErr != nil {
		return s.rootErr
	}
	if _, err := s.Engagement(eng); err != nil {
		return err // before the lock: an ID nobody has makes no lock
	}
	defer s.startDelete(eng)() // FinishDeletes passes over it until this returns
	start := time.Now()
	ev, err := s.markDeleted(eng, at, who)
	if err != nil {
		return err
	}
	if _, err := s.finishDelete(eng); err != nil {
		s.logUnfinished(eng, err)
	}
	s.Log().Info("engagement deleted", "eng", eng, "user", ev.Actor, "ms", time.Since(start).Milliseconds())
	s.notify(Change{Eng: eng, Kind: ChangeContent})
	s.Emit(ev)
	return nil
}

// errNotDue: an engagement is not deleted by its age any more, or not now.
var errNotDue = errors.New("the engagement is not due")

// DeleteDates are the archived engagements that the retention deletes, with
// the time from which the daily run does it. Empty when the archive days are
// 0. An engagement that somebody put back under a deleted ID is not in it: it
// has no row of its own in the database, so nobody knows how old it is.
func (s *Store) DeleteDates() (map[string]time.Time, error) {
	if s.db == nil || s.rootErr != nil {
		return nil, s.rootErr
	}
	r, err := s.db.Retention()
	if err != nil || r.ArchiveDays == 0 {
		return nil, err
	}
	archived, err := s.db.ArchivedEngagements()
	if err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	for id, m := range archived {
		if on, ok := r.DeleteOn(m.ArchivedAt); ok && ValidID(id) && s.there(engDir(id)) {
			out[id] = on
		}
	}
	return out, nil
}

// DeleteDue deletes the engagements whose time has come at now, by ID, as
// yars, and returns how many. The number of days and stop are asked again for
// each one under its lock: the deletions and the waits for a push can be
// long, and a 0 that an admin saves meanwhile ends the run. One that fails is
// logged and does not hold up the next.
func (s *Store) DeleteDue(now time.Time, stop func() bool) int {
	dates, err := s.DeleteDates()
	if err != nil {
		s.Log().Error("retention: the archived engagements are not looked for", "err", err)
		return 0
	}
	n := 0
	for _, id := range slices.Sorted(maps.Keys(dates)) {
		if stop() {
			break
		}
		if dates[id].After(now) {
			continue
		}
		switch err := s.deleteIfDue(id, now, stop); {
		case err == nil:
			n++
		case errors.Is(err, errNotDue), errors.Is(err, ErrNotArchived), errors.Is(err, ErrArchivedAgain), errors.Is(err, ErrNotFound):
			// reopened, archived again or deleted since the list was made
		default:
			s.Log().Error("retention: an archived engagement is not deleted; the next daily run tries again", "eng", id, "err", err)
		}
	}
	return n
}

// deleteIfDue deletes eng when its time has come at now, asked with its lock
// held.
func (s *Store) deleteIfDue(eng string, now time.Time, stop func() bool) error {
	m, err := s.db.EngMeta(eng)
	if err != nil {
		return err
	}
	return s.deleteEngagement(eng, m.ArchivedAt, func() (string, int64, error) {
		r, err := s.db.Retention()
		if err != nil {
			return "", 0, err
		}
		if on, ok := r.DeleteOn(m.ArchivedAt); !ok || on.After(now) || stop() {
			return "", 0, errNotDue
		}
		return System.Name, 0, nil
	})
}

func (s *Store) logUnfinished(eng string, err error) {
	s.Log().Error("the deletion of an engagement is not finished; the daily run and the next start try again", "eng", eng, "err", err)
}

// startDelete counts eng among the deletions in progress until the result is
// called. A count and no lock: a deletion can wait minutes for a push, and
// the daily run must not wait with it.
func (s *Store) startDelete(eng string) (done func()) {
	s.reposMu.Lock()
	defer s.reposMu.Unlock()
	if s.deleting == nil {
		s.deleting = map[string]int{}
	}
	s.deleting[eng]++
	return func() {
		s.reposMu.Lock()
		defer s.reposMu.Unlock()
		if s.deleting[eng]--; s.deleting[eng] == 0 {
			delete(s.deleting, eng)
		}
	}
}

// stopAt is the test hook's word on step: its error is a stop of the server
// there, after which nothing is done and nothing undone.
func (s *Store) stopAt(step string) error {
	if s.deleteHook == nil {
		return nil
	}
	return s.deleteHook(step)
}

// markDeleted is the part that can be refused or taken back: the folder set
// aside and the record written. It returns the event to send once the rest is
// done. The main repo's lock is taken after the count: a large engagement is
// read without holding up the others.
func (s *Store) markDeleted(eng, at string, who func() (string, int64, error)) (Event, error) {
	defer s.LockEngagement(eng)()
	by, token, err := who()
	if err != nil {
		return Event{}, err
	}
	e, err := s.Engagement(eng)
	if err != nil {
		return Event{}, err
	}
	switch m, err := s.db.EngMeta(eng); {
	case err != nil:
		return Event{}, err
	case !m.Archived:
		return Event{}, ErrNotArchived
	case m.ArchivedAt != at:
		return Event{}, ErrArchivedAgain
	}
	// archive refuses it too; a restored folder can have both
	all := func(string) bool { return true } // a director reads it, or nobody
	if err := s.noOpenMove(eng, all, all); err != nil {
		return Event{}, err
	}
	// the record of an earlier deletion, whose folder somebody put back
	old, _, err := s.db.DeletedEngagement(eng)
	if err != nil {
		return Event{}, err
	}
	h, err := s.Holdings(eng)
	if err != nil {
		return Event{}, err
	}
	head, err := s.freshHead(eng)
	if err != nil {
		return Event{}, err
	}

	defer s.LockMain()()
	if err := s.root.Rename(engDir(eng), asideDir(eng)); err != nil {
		return Event{}, fmt.Errorf("the engagement's folder is not set aside: %w", pathless(err))
	}
	s.forget(eng)
	if err := s.syncEngagements(); err != nil {
		_, berr := s.putBack(eng)
		return Event{}, errors.Join(fmt.Errorf("the engagement's folder is not set aside: %w", pathless(err)), berr)
	}
	if err := s.stopAt("record"); err != nil {
		return Event{}, err
	}
	err = s.db.DeleteEngagement(db.DeletedEngagement{Eng: eng, Type: e.Type, Source: e.Source, Starts: e.Start, Ends: e.End,
		Findings: h.Findings - h.Shown[workflow.Withdrawn], Reported: h.Shown["reported"], DeletedBy: by}, h.line(head))
	if err != nil {
		// the commit can stand and only its answer be lost
		switch now, _, rerr := s.db.DeletedEngagement(eng); {
		case rerr != nil:
			// nobody knows: the folder stays aside, and the next run decides
			return Event{}, errors.Join(err, rerr)
		case now == old:
			_, berr := s.putBack(eng)
			return Event{}, errors.Join(err, berr)
		}
	}
	return Event{Kind: EventEngDeleted, Actor: by, Token: token, Eng: eng, Type: e.Type, Count: h.Findings}, nil
}

// syncEngagements puts the names in engagements/ on the disk.
func (s *Store) syncEngagements() error {
	f, err := s.root.Open("engagements")
	if err != nil {
		return err
	}
	defer f.Close()
	return syncDir(f)
}

// forget drops what is remembered of eng's repo.
func (s *Store) forget(eng string) {
	s.Invalidate(eng)
	s.reposMu.Lock()
	delete(s.repos, eng)
	s.reposMu.Unlock()
}

// putBack gives eng's folder its name back and reports whether one was aside.
// Only an empty folder makes room for it. The caller holds both locks.
func (s *Store) putBack(eng string) (bool, error) {
	if !s.there(asideDir(eng)) {
		return false, nil
	}
	if _, err := s.dropEmpty(eng); err != nil {
		return false, err
	}
	if err := s.root.Rename(asideDir(eng), engDir(eng)); err != nil {
		return false, fmt.Errorf("the engagement's folder does not get its name back: %w", pathless(err))
	}
	s.forget(eng)
	return true, nil
}

// there reports whether p exists; after an error other than "no such file" it
// is taken for there.
func (s *Store) there(p string) bool {
	_, err := s.root.Lstat(p)
	return !errors.Is(err, fs.ErrNotExist)
}

// dropEmpty removes engagements/<eng> when it is an empty folder, as git makes
// one for a pointer, and reports whether it did. Anything else there is an
// error and stays.
func (s *Store) dropEmpty(eng string) (bool, error) {
	fi, err := s.root.Lstat(engDir(eng))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, pathless(err)
	}
	// Remove takes no folder with something in it
	if !fi.IsDir() || s.root.Remove(engDir(eng)) != nil {
		return false, fmt.Errorf("%s is there again; nothing of it is removed", engDir(eng))
	}
	return true, nil
}

// What finishDelete did.
const (
	deleteFinished = "finished"
	deleteUndone   = "undone" // there was no record: the folder went back to its name
)

// finishDelete does steps 3 to 5 of eng's deletion, what is left of them, and
// says what it did: "" when nothing was left. It can run any number of times.
func (s *Store) finishDelete(eng string) (did string, err error) {
	if !ValidID(eng) { // a record can come from an uploaded backup
		return "", ErrNotFound
	}
	did, left, err := s.finishMain(eng)
	if err != nil || !left {
		return did, err
	}
	if err := s.stopAt("files"); err != nil {
		return "", err
	}
	err = s.root.RemoveAll(asideDir(eng))
	if err != nil {
		err = fmt.Errorf("the folder of a deleted engagement is not removed: %w", pathless(err))
	}
	if err := errors.Join(err, s.dropEvidence(eng), s.dropIssued(eng)); err != nil {
		return "", err // the record stays open
	}
	if err := s.stopAt("finished"); err != nil {
		return "", err
	}
	if err := s.db.FinishDeleted(eng); err != nil {
		return "", err
	}
	return deleteFinished, nil
}

// finishMain is the part of finishDelete under both locks: the folder goes
// back when there is no record, else the engagement leaves the main repo.
// left: files or the record wait for the steps after it.
func (s *Store) finishMain(eng string) (did string, left bool, err error) {
	defer s.lockNew(eng)()
	rec, ok, err := s.db.DeletedEngagement(eng)
	if err != nil {
		return "", false, err
	}
	if !ok {
		if back, err := s.putBack(eng); err != nil || !back {
			return "", false, err
		}
		return deleteUndone, false, nil
	}
	if left, err = s.dropEmpty(eng); err != nil {
		return "", false, err
	}
	s.forget(eng)
	if err := s.stopAt("main"); err != nil {
		return "", false, err
	}
	before, err := s.freshHead("")
	if err != nil {
		return "", false, err
	}
	// always by yars: a start can finish it without the account, and the
	// record says who deleted it
	if err := s.removeSubmodule(eng, "engagement "+eng+": delete", System); err != nil {
		return "", false, err
	}
	after, err := s.freshHead("")
	if err != nil {
		return "", false, err
	}
	left = left || after != before || rec.Finished == "" || s.there(asideDir(eng)) || s.there(evidenceDir(eng)) || s.there(issuedDir(eng))
	return "", left, nil
}

// FinishDeletes ends the deletions that a stop or a failure cut off, and
// undoes one that was cut off before the database said so. It passes over a
// deletion in progress. The start calls it before anything reads the
// engagements, and the daily run. It logs what it does and never stops the
// start.
func (s *Store) FinishDeletes() {
	if s.db == nil || s.rootErr != nil {
		return
	}
	ids, recorded, err := s.cutOffDeletes()
	if err != nil {
		s.Log().Error("the deletions that a stop cut off are not looked for", "err", err)
		return
	}
	// after the look: one that ended in between is then found finished
	s.reposMu.Lock()
	running := maps.Clone(s.deleting)
	s.reposMu.Unlock()
	for _, id := range ids {
		if running[id] > 0 {
			continue
		}
		switch did, err := s.finishDelete(id); {
		case err != nil:
			s.logUnfinished(id, err)
		case did == deleteFinished:
			s.Log().Warn("a deletion that a stop cut off is finished", "eng", id)
		case did == deleteUndone:
			s.Log().Warn("a deletion that a stop cut off before it deleted anything is undone", "eng", id)
		}
	}
	if recorded {
		if err := s.db.SweepDeleted(); err != nil {
			s.Log().Error("late rows of deleted engagements are not removed", "err", err)
		}
	}
}

// cutOffDeletes are the engagements with something left of a deletion: a
// folder aside, or a record that is not finished, whose engagement the main
// repo still names, or that has a folder. recorded: there is a record.
// Without one it starts no git process.
func (s *Store) cutOffDeletes() (ids []string, recorded bool, err error) {
	ents, err := s.readDir("engagements")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, false, pathless(err)
	}
	for _, e := range ents {
		if id, ok := strings.CutPrefix(e.Name(), DeletedPrefix); ok && ValidID(id) {
			ids = append(ids, id)
		}
	}
	recs, err := s.db.DeletedEngagements()
	if err != nil || len(recs) == 0 {
		return ids, false, err
	}
	links, err := s.repo.Gitlinks("HEAD", "engagements")
	if err != nil {
		return nil, true, err
	}
	for _, r := range recs {
		if !ValidID(r.Eng) || slices.Contains(ids, r.Eng) {
			continue
		}
		if r.Finished == "" || links[r.Eng] != "" || s.there(engDir(r.Eng)) || s.there(evidenceDir(r.Eng)) || s.there(issuedDir(r.Eng)) {
			ids = append(ids, r.Eng)
		}
	}
	return ids, true, nil
}

// IDDeleted reports whether id is the ID of a deleted engagement.
func (s *Store) IDDeleted(id string) (bool, error) {
	if s.db == nil {
		return false, nil
	}
	_, gone, err := s.db.DeletedEngagement(id)
	return gone, err
}

// unused refuses the ID of a deleted engagement (ErrEngagementTaken), also
// while its folder is aside and the database has not said yet whether it is
// deleted: that folder may go back to its name.
func (s *Store) unused(id string) error {
	if s.there(asideDir(id)) {
		return ErrEngagementTaken
	}
	if gone, err := s.IDDeleted(id); err != nil || gone {
		return cmpErr(err, ErrEngagementTaken)
	}
	return nil
}
