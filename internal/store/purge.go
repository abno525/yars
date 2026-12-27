package store

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/workflow"
)

// ErrPurgeIncomplete: the history was rewritten (the purge happened), but a
// step after it failed: git's cleanup, the mark, the audit entry or the
// main repository's pointer. Purging again finishes what can be finished.
var ErrPurgeIncomplete = errors.New("purged from history, but not finished")

var errPurge = &workflow.Denied{Reason: "only a director or a lead can purge a file"}

// PurgeFromHistory removes every earlier version of an attachment from the
// engagement's git history (the original of a redacted file).
// Directors only; not on an archived engagement. It runs under the
// engagement's lock, so a save is wholly before or after it. A failure
// before git's gc puts the repository back as it was; once gc ran there is
// no way back, so the purge is recorded and the error says the cleanup
// failed. The removed blobs are remembered: a finding moved here cannot bring
// them back (notPurgedIn), and a purge that was cut off can be finished.
func (s *Store) PurgeFromHistory(engID, dir, name string, u config.User) error {
	if !workflow.AtLeast(s.In(u, engID), "director") {
		return errPurge
	}
	if s.db == nil {
		return ErrNoDB
	}
	if !ValidID(engID) || !ValidID(dir) || !attachmentRe.MatchString("attachments/"+name) {
		return ErrNotFound
	}
	ref, err := s.Finding(engID, dir) // before the lock: it reads under it
	if err != nil {
		return err
	}
	fid := ref.F.Meta.ID
	p := "findings/" + ref.Dir + "/attachments/" + name
	return s.purgeFile(engID, p, fid, name, versionPaths(p, fid, name), u)
}

// PurgeReportAttachment is PurgeFromHistory of a report picture.
func (s *Store) PurgeReportAttachment(engID, name string, u config.User) error {
	if !workflow.AtLeast(s.In(u, engID), "director") {
		return errPurge
	}
	if s.db == nil {
		return ErrNoDB
	}
	if !attachmentRe.MatchString("attachments/" + name) {
		return ErrNotFound
	}
	if _, err := s.Engagement(engID); err != nil {
		return err
	}
	p := "report/attachments/" + name
	return s.purgeFile(engID, p, reportFiles, name, func(q string) bool { return q == p }, u)
}

// purgeFile is a purge of one file by a director: p is its path in the
// engagement's repository, versions matches the paths its versions have, and
// fid and name are what the redaction mark and the audit row have.
func (s *Store) purgeFile(engID, p, fid, name string, versions func(string) bool, u config.User) error {
	unlock := s.LockEngagement(engID)
	defer unlock()
	if err := s.leadsNow(u, engID, errPurge); err != nil {
		return err
	}
	if err := s.writable(engID); err != nil {
		return err
	}
	r, err := s.EngRepo(engID)
	if err != nil {
		return err
	}
	changed := func() {
		if fid != reportFiles { // a Change is about a finding
			s.notify(Change{Eng: engID, Fid: fid, Kind: ChangeContent})
		}
	}
	keep, err := r.BlobAt("HEAD", p)
	if err != nil {
		return err
	}
	if keep == "" {
		return ErrNotFound
	}
	all, err := r.BlobsWhere(versions)
	if err != nil {
		return err
	}
	var old []string
	for _, b := range all {
		if b != keep {
			old = append(old, b)
		}
	}
	// the mark and the audit row are one write: without its mark a file has no
	// Purge, and nobody could press it again for a row that is missing
	record := func(done bool, detail string) error {
		return s.db.Tx(func(tx *db.Tx) error {
			if done {
				if err := tx.MarkPurged(engID, fid, name, nil); err != nil {
					return err
				}
			}
			if detail == "" {
				return nil
			}
			return tx.Audit(u.Username, "attachment.purge", engID+"/"+strings.TrimSuffix(fid, "/")+"/"+name, detail)
		})
	}
	if len(old) == 0 {
		// nothing earlier in history (or purged before, and that purge did
		// not finish): its cleanup runs again while an original it removed
		// is still on disk; then the mark goes, and the main repo's pointer
		// follows
		purged, err := s.finishCleanup(r, engID)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrPurgeIncomplete, err)
		}
		marked, err := s.db.Unpurged(engID, fid)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrPurgeIncomplete, err)
		}
		detail := ""
		if marked[name] && purged[name] { // a purge of this name did not come to its end
			detail = "finished, no earlier version left"
		}
		if err := errors.Join(record(true, detail), s.SyncPointers()); err != nil {
			return fmt.Errorf("%w: %w", ErrPurgeIncomplete, err)
		}
		changed()
		return nil
	}
	head0, err := gitrepo.ReadHead(r.Dir)
	if err != nil {
		return err
	}
	// the ids are remembered first: once the history is rewritten nothing
	// else knows them, and the cleanup needs them
	added, err := s.db.AddPurgedBlobs(engID, name, old)
	if err != nil {
		return err
	}
	err = r.DropOldBlobsWith(p, keep, old, s.beforePurgeGC)
	if err != nil && !errors.Is(err, gitrepo.ErrPurgeCleanup) {
		// put back only what moved: git refuses a rewrite of a dirty work
		// tree, and a reset would throw that change away
		if h, herr := gitrepo.ReadHead(r.Dir); herr != nil || h != head0 {
			if rerr := r.ResetTo(head0); rerr != nil {
				return fmt.Errorf("%w; and putting %s back: %v", err, head0, rerr) // the ids stay: the rewrite may stand
			}
		}
		s.Invalidate(engID)
		if derr := s.db.DropPurgedBlobs(engID, added); derr != nil {
			s.Log().Error("purge: the blob ids are not forgotten", "eng", engID, "finding", fid, "err", derr)
		}
		return err
	}
	// rewritten (and perhaps not cleaned up): record it all; the mark goes
	// once the originals are off the disk too (Purge again runs gc)
	s.Invalidate(engID)
	detail := fmt.Sprintf("%d earlier versions", len(old))
	if len(old) == 1 {
		detail = "1 earlier version"
	}
	if err != nil {
		detail += ", not finished"
	}
	// the main repo's pointer follows the new history (engagement, then main)
	err = errors.Join(err, record(err == nil, detail), s.SyncPointers())
	changed()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPurgeIncomplete, err)
	}
	return nil
}

// versionPaths matches the paths an attachment's versions have in its
// engagement's repository: p, and name under every folder name the finding
// fid has had (it can be renamed, before or after the redaction):
// "<id>" or "<id>-<slug>".
func versionPaths(p, fid, name string) func(string) bool {
	return func(q string) bool {
		seg := strings.Split(q, "/")
		return q == p || len(seg) == 4 && seg[0] == "findings" && (seg[1] == fid || strings.HasPrefix(seg[1], fid+"-")) &&
			seg[2] == "attachments" && seg[3] == name
	}
}

// earlierVersions is the set of blob ids the attachment at p (finding
// fid's name) had before the one at HEAD: in its engagement's history
// (versionPaths), and those a purge there took out already.
func (s *Store) earlierVersions(engID, p, fid, name string) (map[string]bool, error) {
	r, err := s.EngRepo(engID)
	if err != nil {
		return nil, err
	}
	keep, err := r.BlobAt("HEAD", p)
	if err != nil {
		return nil, err
	}
	all, err := r.BlobsWhere(versionPaths(p, fid, name))
	if err != nil {
		return nil, err
	}
	old := map[string]bool{}
	for _, b := range all {
		old[b] = true
	}
	if s.db != nil {
		purged, err := s.db.PurgedBlobs(engID)
		if err != nil {
			return nil, err
		}
		for b, n := range purged {
			if n == name {
				old[b] = true
			}
		}
	}
	delete(old, keep)
	return old, nil
}

// RetestHolders lists the retests made from the finding's engagement (and
// theirs) whose repository holds an earlier version of its attachment
// name, in its files or its history: one a Purge from history removes
// here, or removed. Each is its copy of the finding, or only the
// engagement (Dir "") when the copy is gone. A purge is per engagement; a
// director purges there too. unread names the retests whose
// repository could not be read (one being made, or broken): they may hold
// it too.
func (s *Store) RetestHolders(engID, dir, name string) (held []FindingRef, unread []string, err error) {
	if !ValidID(engID) || !ValidID(dir) || !attachmentRe.MatchString("attachments/"+name) {
		return nil, nil, ErrNotFound
	}
	ref, err := s.Finding(engID, dir)
	if err != nil {
		return nil, nil, err
	}
	fid := ref.F.Meta.ID
	old, err := s.earlierVersions(engID, "findings/"+ref.Dir+"/attachments/"+name, fid, name)
	if err != nil || len(old) == 0 {
		return nil, nil, err
	}
	rts, err := s.retestsOf(engID)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range rts {
		h, cp := FindingRef{EngID: e.ID}, ""
		if c, ok, _ := s.copyIn(e, fid); ok { // unread: its history is looked at all the same
			h, cp = c, "findings/"+c.Dir+"/attachments/"+name
		}
		cr, err := s.EngRepo(e.ID)
		var blobs []string
		if err == nil {
			blobs, err = cr.BlobsWhere(versionPaths(cp, fid, name))
		}
		if err != nil {
			s.Log().Error("purge: a retest's copies are not read", "eng", e.ID, "source", engID, "finding", fid, "err", err)
			unread = append(unread, e.ID)
			continue
		}
		if slices.ContainsFunc(blobs, func(b string) bool { return old[b] }) {
			held = append(held, h)
		}
	}
	broken, err := s.brokenRetests(engID, rts, fid)
	return held, append(unread, broken...), err
}

// finishCleanup completes an earlier purge of the engagement that stopped
// after its rewrite (the server stopped, gc failed): the backup refs and
// reflogs go, and gc runs while a purged blob the current files do not
// hold is still on disk (whatever file it was purged for). names are the files
// a purge there took a blob of.
func (s *Store) finishCleanup(r *gitrepo.Repo, engID string) (names map[string]bool, err error) {
	purged, err := s.db.PurgedBlobs(engID)
	if err != nil {
		return nil, err
	}
	names = map[string]bool{}
	ids := make([]string, 0, len(purged))
	for b, name := range purged {
		names[name] = true
		ids = append(ids, b)
	}
	return names, r.FinishDrop(ids)
}
