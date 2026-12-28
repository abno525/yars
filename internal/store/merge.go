package store

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// EventMerge is the chat event of a finding another one was merged into
// (its text is the merged finding's ID).
const EventMerge = "merge"

var errMerge = &workflow.Denied{Reason: "only a director or a lead can merge findings"}

// Merge moves finding src into dst as u (a director): src's sections are
// appended to dst's under a "### Merged from <ID>" heading, its assets
// and its references are added to dst's, its attachments are copied (renamed when dst has one of
// the same name), its authors become co-authors of dst (mergeAuthors) and its
// finders dst's (mergeFinders), all in one commit. Then, still under the
// engagement's lock, src is withdrawn as a duplicate of dst with the reason
// "merged into <dst ID>", and dst gets a merge event (mergedTx): until the commit
// is made src stays in the report. A stop between the two is ended by the next
// start (Recover), a write that failed by the next change of either finding
// (endMerges). Placeholders left in src's sections are to be filled first
// (mergeFilled). A src with nothing to move makes no commit.
func (s *Store) Merge(engID, srcDir, dstDir string, u config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	src, err := s.Finding(engID, srcDir)
	if err != nil {
		return err
	}
	dst, err := s.Finding(engID, dstDir)
	if err != nil {
		return err
	}
	if src.Dir == dst.Dir {
		return fmt.Errorf("%w: a finding can't be merged into itself", ErrInvalidValue)
	}
	if u = s.In(u, engID); !workflow.AtLeast(u, "director") {
		return errMerge
	}
	if err := s.mayMerge(src, dst, u); err != nil {
		return err
	}
	key := engID + "/" + src.Dir
	if _, busy := s.merging.LoadOrStore(key, true); busy {
		return fmt.Errorf("%w: %s is being merged", ErrConflict, src.F.Meta.ID)
	}
	defer s.merging.Delete(key)
	if err := s.writable(engID); err != nil {
		return err
	}
	srcID, err := s.merge(engID, src, dst.Dir, u)
	if err != nil || srcID == "" {
		return err
	}
	ev := userEvent(EventMerged, u, dst)
	ev.Source = srcID
	s.Emit(ev)
	return nil
}

// mayMerge refuses the merge of src into dst as the two are now: before the
// engagement's lock, and again under it.
func (s *Store) mayMerge(src, dst FindingRef, u config.User) error {
	if err := s.Flow().Check(u, src.F.Meta, workflow.Withdraw); err != nil {
		return err
	}
	if !workflow.Active(dst.F.Meta.Status) {
		return &workflow.Denied{Reason: dst.F.Meta.ID + " is withdrawn"}
	}
	if src.F.Meta.ID == dst.F.Meta.ID { // two folders with one ID
		return errOwnDuplicate
	}
	return s.mergeFilled(src)
}

// mergeFilled refuses the merge of src while a section of it, which the target
// would get, has a placeholder of its template (Meta.Unfilled): only src says
// that it was made from one, so nothing would hold the target. It names them as
// Submit does.
func (s *Store) mergeFilled(src FindingRef) error {
	left := unfilled(&finding.Finding{Meta: finding.Meta{Extra: src.F.Meta.Extra}, Sections: src.F.Sections}, s.Config())
	if len(left) == 0 {
		return nil
	}
	return &workflow.Denied{Reason: "cannot merge " + src.F.Meta.ID + ": fill " + strings.Join(left, "; fill ")}
}

// mergedInto is the finding that a merge (Merge) put ref into, through further
// merges, or ref itself when it is not withdrawn. ok is false for one that was
// withdrawn in another way, or whose target is. A reason typed by hand has no
// merge event in the target's chat.
func (s *Store) mergedInto(ref FindingRef) (to FindingRef, ok bool, err error) {
	for seen := []string{}; !workflow.Active(ref.F.Meta.Status); {
		w := ref.F.Meta.Withdrawn
		if w == nil || slices.Contains(seen, ref.Dir) {
			return FindingRef{}, false, nil
		}
		seen = append(seen, ref.Dir)
		id, cut := strings.CutPrefix(w.Reason, mergedReason)
		if !cut || !ValidID(id) {
			return FindingRef{}, false, nil
		}
		to, err := s.Finding(ref.EngID, id)
		if errors.Is(err, ErrNotFound) || err == nil && to.F.Meta.ID != id {
			return FindingRef{}, false, nil
		}
		if err != nil {
			return FindingRef{}, false, err
		}
		msgs, err := s.Chat(to.EngID, to.Dir)
		if err != nil {
			return FindingRef{}, false, err
		}
		if !slices.ContainsFunc(msgs, func(m chat.Message) bool { return m.Event == EventMerge && m.Text == ref.F.Meta.ID }) {
			return FindingRef{}, false, nil
		}
		ref = to
	}
	return ref, true, nil
}

// mergedReason starts the reason of a merged finding's withdrawal; the target's
// ID ends it.
const mergedReason = "merged into "

// mergedTx is the database write that belongs to a merge into dst: its source is
// withdrawn as dst's duplicate, and each of the two gets its event. was is the
// source's state before; one that is withdrawn already (a workflow step takes no
// lock) stays as it is. When dst was withdrawn meanwhile the source stays in the
// report, and refused says why.
//
// oldHash and newHash are dst's digests before and after the merge's commit (""
// when it had none): the journal row of the commit goes, and the approval of a
// target that was approved when it was read is carried, as with any edit of it
// (carryApproval).
func mergedTx(tx *db.Tx, eng, dst, oldHash, newHash string, m db.Merge) (was db.State, refused, err error) {
	if newHash != "" {
		if err := tx.DropIntent(eng, dst); err != nil {
			return was, nil, err
		}
		if m.Carry {
			if _, err := carryApprovalTx(tx, eng, dst, oldHash, newHash); err != nil {
				return was, nil, err
			}
		}
	}
	err = checkDuplicate(tx, eng, m.Source, dst)
	if den := (*workflow.Denied)(nil); errors.As(err, &den) {
		return was, err, nil
	}
	if err != nil {
		return was, nil, err
	}
	if was, err = tx.State(eng, m.Source); err != nil {
		return was, nil, err
	}
	event := func(fid, kind, text string) error {
		return tx.AddMessage(eng, fid, chat.Message{ID: chat.NewID(), TS: time.Now().UTC().Truncate(time.Second), User: m.User, Event: kind, Text: text, Token: m.Token})
	}
	if workflow.Active(was.Status) {
		next := was
		next.Reviewers = slices.Clone(was.Reviewers)
		withdrawState(&next, m.User, mergedReason+dst, workflow.Duplicate, dst)
		if err := tx.PutState(eng, m.Source, next); err != nil {
			return was, nil, err
		}
		if err := event(m.Source, string(workflow.Withdraw), mergedReason+dst); err != nil {
			return was, nil, err
		}
	}
	return was, nil, event(dst, EventMerge, m.Source)
}

// attachLinkRe finds attachment links in Markdown; a trailing dot is
// punctuation unless the name with it exists.
var attachLinkRe = regexp.MustCompile(`attachments/[A-Za-z0-9][A-Za-z0-9._-]*`)

// relink points the links to renamed attachments (old name to new) at
// their new names, matching whole names only.
func relink(body string, renames map[string]string) string {
	if len(renames) == 0 {
		return body
	}
	return attachLinkRe.ReplaceAllStringFunc(body, func(m string) string {
		name := strings.TrimPrefix(m, "attachments/")
		for n := name; n != ""; n = strings.TrimSuffix(n, ".") {
			if to, ok := renames[n]; ok {
				return "attachments/" + to + name[len(n):]
			}
			if !strings.HasSuffix(n, ".") {
				break
			}
		}
		return m
	})
}

// writeMerged makes the database write of the merge m into dst (mergedTx), whose
// source is src, and tells the pages. The caller holds the engagement's lock and
// sends gone, the withdrawal of src, once it is released; it is empty for a
// source that was withdrawn already.
func (s *Store) writeMerged(src, dst FindingRef, oldHash, newHash string, m db.Merge) (gone Event, err error) {
	eng, dstID := dst.EngID, dst.F.Meta.ID
	var was db.State
	var refused error
	seq, err := s.db.TxForSeq(eng, func(tx *db.Tx) (err error) {
		was, refused, err = mergedTx(tx, eng, dstID, oldHash, newHash, m)
		return err
	})
	if err != nil || refused != nil {
		return gone, cmpErr(err, refused)
	}
	for _, fid := range []string{m.Source, dstID} {
		s.notify(Change{Eng: eng, Fid: fid, Kind: ChangeState, Seq: seq})
	}
	if workflow.Active(was.Status) {
		applyState(&src.F.Meta, was, src.Full, s.Flow())
		gone = userEvent(EventStatus, config.User{Username: m.User, Token: m.Token}, src)
		gone.Action, gone.From, gone.To = string(workflow.Withdraw), src.F.Meta.Status, workflow.Withdrawn
		gone.Reason, gone.WithdrawType, gone.DuplicateOf = mergedReason+dstID, workflow.Duplicate, dstID
	}
	return gone, nil
}

// endMerges makes the database write that a merge of the finding fid of eng ("":
// of any), or into it, still owes: its commit is made, and the write after it
// failed. It goes before any other change of the two, and before an archive. The
// journal row counts only for the text that the commit wrote, and a source that is
// still in the report could be merged or moved a second time. The row of a merge
// that has no commit goes.
//
// The caller holds the engagement's lock and sends the events once it is
// released. With any, a finding read before may be withdrawn now.
func (s *Store) endMerges(eng, fid string) (told []Event, err error) {
	if s.db == nil {
		return nil, nil
	}
	rows, err := s.db.Intents()
	if err != nil {
		return nil, err
	}
	for _, in := range rows {
		if in.Eng != eng || in.Kind != db.IntentMerge || !usableKind(in) {
			continue
		}
		if fid != "" && fid != in.Fid && fid != in.Merge.Source {
			continue
		}
		dst, _, derr := s.read(eng, in.Fid, nil)
		src, _, serr := s.read(eng, in.Merge.Source, nil)
		bad := (*UnreadableError)(nil)
		switch err := errors.Join(derr, serr); {
		case errors.Is(err, ErrNotFound), errors.As(err, &bad):
			continue // changed by hand: the next start says so
		case err != nil:
			return told, err
		case dst.F.Meta.ID != in.Fid || src.F.Meta.ID != in.Merge.Source:
			continue
		}
		landed, err := s.landed(dst, in)
		if err != nil {
			return told, err
		}
		if !landed {
			if dst.Full != in.Old {
				s.Log().Warn("merge: the target was changed outside YARS after the commit; the source is not withdrawn", "eng", eng, "finding", LogID(in.Merge.Source))
			}
			if err := s.db.DropIntentRow(in); err != nil {
				return told, err
			}
			continue
		}
		gone, err := s.writeMerged(src, dst, in.Old, in.New, *in.Merge)
		if den := (*workflow.Denied)(nil); errors.As(err, &den) {
			continue // the target is withdrawn: the source stays in the report
		}
		if err != nil {
			return told, err
		}
		if gone.Kind != "" {
			told = append(told, gone)
		}
		merged := userEvent(EventMerged, config.User{Username: in.Merge.User, Token: in.Merge.Token}, dst)
		merged.Source = in.Merge.Source
		told = append(told, merged)
	}
	return told, nil
}

// merge is Merge's commit into dst and the database write that belongs to it
// (writeMerged), both under the engagement's lock; the write is journaled before
// the commit (db.Merge). It returns src's ID, or "" when an earlier merge of the
// two owed its write until now: that is made and told (endMerges), and nothing
// else is left to do.
func (s *Store) merge(engID string, src FindingRef, dstDir string, u config.User) (string, error) {
	row := db.Merge{User: u.Username, Token: u.Token}
	status := "" // the target's, as read
	var told []Event
	write := func(dst FindingRef, oldHash, newHash string) error {
		gone, err := s.writeMerged(src, dst, oldHash, newHash, row)
		told = append(told, gone)
		return err
	}
	_, ev, err := s.writeFinding(findingEdit{eng: engID, dir: dstDir, by: u.GitAuthor(),
		files: func(dst FindingRef, _ []byte) (map[string][]byte, string, error) {
			if err := s.mayEdit(u, engID, dst.F.Meta); err != nil {
				return nil, "", err
			}
			if err := s.leadsNow(u, engID, errMerge); err != nil {
				return nil, "", err
			}
			var err error
			if told, err = s.endMerges(engID, src.F.Meta.ID); err != nil { // of another target
				return nil, "", err
			}
			if src, _, err = s.read(engID, src.Dir, nil); err != nil {
				return nil, "", err
			}
			if err := s.notMoving(engID, src.F.Meta.ID); err != nil { // its text is in the new engagement too
				return nil, "", err
			}
			if to, ok, err := s.mergedInto(src); err != nil || ok && to.Dir == dst.Dir {
				return nil, "", err // Merge saw it in the report: writeFinding ended the merge
			}
			if err := s.mayMerge(src, dst, u); err != nil { // changed since Merge looked
				return nil, "", err
			}
			row.Source, status = src.F.Meta.ID, dst.F.Meta.Status
			files, err := s.mergeFiles(engID, src, dst)
			for p := range files {
				if p != findingPath(engID, dst.Dir) {
					row.File = path.Base(p)
				}
			}
			if err == nil && len(files) == 0 { // git has no commit for a source with nothing to move
				err = write(dst, "", "")
			}
			return files, "merge " + row.Source, err
		},
		intent: func() *db.Intent {
			row.Carry = carryIntent(status) != nil
			return &db.Intent{Kind: db.IntentMerge, Merge: &row}
		},
		then: func(dst FindingRef, oldHash, newHash string) error {
			err := write(dst, oldHash, newHash)
			if den := (*workflow.Denied)(nil); err != nil && !errors.As(err, &den) {
				s.Log().Error("merge: the source is not withdrawn; the next change of one of the two does it, or the next start", "eng", engID, "finding", LogID(row.Source), "err", err)
			}
			return err
		},
	})
	for _, e := range append(told, ev) {
		if e.Kind != "" {
			s.Emit(e)
		}
	}
	return row.Source, err
}

// mergeFiles are the files a merge of src writes into dst: none when src has
// nothing to move.
func (s *Store) mergeFiles(engID string, src, dst FindingRef) (map[string][]byte, error) {
	f, before := dst.F, slices.Clone(dst.F.Bytes())
	srcID := src.F.Meta.ID
	files := map[string][]byte{}
	// attachments: copy, renaming on a clash
	renames := map[string]string{}
	atts, err := s.AttachmentsOf(src)
	if err != nil {
		return nil, err
	}
	dad := attachDir(engID, dst.Dir)
	have, err := s.namesIn(dad)
	if err != nil {
		return nil, err
	}
	taken := func(n string) bool { return have[strings.ToLower(n)] }
	for _, at := range atts {
		b, err := s.readAttachment(engID, src.Dir, "attachments/"+at.Name, 0)
		if err != nil {
			return nil, fmt.Errorf("%w: attachment %s of %s can't be read", ErrInvalidValue, at.Name, srcID)
		}
		n := at.Name
		if taken(n) {
			n = FreeName(srcID+"-"+n, taken)
			renames[at.Name] = n
		}
		have[strings.ToLower(n)] = true
		files[path.Join(dad, n)] = b
	}
	for _, sec := range src.F.Sections {
		body := strings.Trim(sec.Body, "\n")
		if strings.TrimSpace(body) == "" {
			continue
		}
		body = relink(body, renames)
		cur, _ := f.Section(sec.Name)
		merged := "### Merged from " + srcID + "\n\n" + body
		if c := strings.Trim(cur, "\n"); strings.TrimSpace(c) != "" {
			merged = c + "\n\n" + merged
		}
		if err := finding.ValidateBody(merged); err != nil {
			return nil, &SectionError{sec.Name, err}
		}
		f.SetSection(sec.Name, merged)
	}
	assets := slices.Clone(f.Meta.Assets)
	add := src.F.Meta.Assets
	if f.Meta.Retest == nil { // only a copy's assets have results
		add, _ = withoutResults(add)
	}
	for _, a := range add {
		if !slices.ContainsFunc(assets, func(x finding.Asset) bool { return x.Key() == a.Key() }) {
			assets = append(assets, a)
		}
	}
	if len(assets) > len(f.Meta.Assets) {
		if err := f.SetMeta("assets", assets); err != nil {
			return nil, err
		}
	}
	if err := mergeReferences(f, src.F.Meta); err != nil {
		return nil, err
	}
	if err := mergeFinders(f, src.F.Meta); err != nil {
		return nil, err
	}
	if err := mergeAuthors(f, src.F.Meta); err != nil {
		return nil, err
	}
	if b := f.Bytes(); len(files) > 0 || !bytes.Equal(b, before) {
		files[findingPath(engID, dst.Dir)] = b
	}
	return files, nil
}
