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
// finders dst's (mergeFinders), all in one commit. src is withdrawn first, as a duplicate
// of dst with the reason "merged into <dst ID>", so a second merge of it is
// refused, and so is one into a dst that was withdrawn meanwhile or has
// src's ID; when the commit fails its state is put back. Placeholders left in
// src's sections are to be filled first (mergeFilled). A src with nothing
// to move makes no commit. Then dst gets a merge event.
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
	if err := s.Flow().Check(u, src.F.Meta, workflow.Withdraw); err != nil {
		return err
	}
	if !workflow.Active(dst.F.Meta.Status) {
		return &workflow.Denied{Reason: dst.F.Meta.ID + " is withdrawn"}
	}
	if err := s.mergeFilled(src); err != nil {
		return err
	}
	key := engID + "/" + src.Dir
	if _, busy := s.merging.LoadOrStore(key, true); busy {
		return fmt.Errorf("%w: %s is being merged", ErrConflict, src.F.Meta.ID)
	}
	defer s.merging.Delete(key)
	prev, err := s.db.State(engID, src.F.Meta.ID)
	if err != nil {
		return err
	}
	dstID := dst.F.Meta.ID
	if err := s.Withdraw(engID, src.Dir, WithdrawAs{Type: workflow.Duplicate, DuplicateOf: dst.Dir}, "merged into "+dstID, u, nil); err != nil {
		return err
	}
	srcID, err := s.mergeContent(engID, src.Dir, dst.Dir, u)
	if err != nil {
		if rerr := s.unwithdraw(engID, src.Dir, prev, dstID, u); rerr != nil {
			s.Log().Error("merge: the source is not put back", "eng", engID, "finding", src.F.Meta.ID, "err", rerr)
		}
		return err
	}
	err = s.changeState(engID, dst.Dir, func(FindingRef, *db.State, string) ([]chat.Message, error) {
		return []chat.Message{{ID: chat.NewID(), TS: time.Now().UTC().Truncate(time.Second), User: u.Username, Event: EventMerge, Text: srcID, Token: u.Token}}, nil
	})
	if err != nil { // the merge itself is done; only its event is missing
		s.Log().Error("merge: the event is not written", "eng", engID, "finding", dstID, "err", err)
	}
	ev := userEvent(EventMerged, u, dst)
	ev.Source = srcID
	s.Emit(ev)
	return nil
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
		id, cut := strings.CutPrefix(w.Reason, "merged into ")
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

// unwithdraw puts back the state a merge's source had before it was
// withdrawn, with a restore event.
func (s *Store) unwithdraw(engID, dir string, prev db.State, dstID string, u config.User) error {
	var done Event
	err := s.changeState(engID, dir, func(ref FindingRef, st *db.State, _ string) ([]chat.Message, error) {
		done = userEvent(EventStatus, u, ref)
		done.Action, done.From, done.To = string(workflow.Revise), ref.F.Meta.Status, prev.Status
		*st = prev
		return []chat.Message{{ID: chat.NewID(), TS: time.Now().UTC().Truncate(time.Second), User: u.Username, Event: string(workflow.Revise), Text: "merge into " + dstID + " failed", Token: u.Token}}, nil
	})
	if err == nil {
		s.Emit(done)
	}
	return err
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

// mergeContent is Merge's commit into dst; it returns src's ID.
func (s *Store) mergeContent(engID, srcDir, dstDir string, u config.User) (string, error) {
	var srcID string
	_, err := s.changeFiles(engID, dstDir, u, func(ref FindingRef) (map[string][]byte, string, error) {
		if err := s.leadsNow(u, engID, errMerge); err != nil {
			return nil, "", err
		}
		sr, _, err := s.read(engID, srcDir, nil)
		if err != nil {
			return nil, "", err
		}
		if err := s.mergeFilled(sr); err != nil { // edited since Merge looked
			return nil, "", err
		}
		f, before := ref.F, slices.Clone(ref.F.Bytes())
		srcID = sr.F.Meta.ID
		files := map[string][]byte{}
		// attachments: copy, renaming on a clash
		renames := map[string]string{}
		atts, err := s.AttachmentsOf(sr)
		if err != nil {
			return nil, "", err
		}
		dad := attachDir(engID, ref.Dir)
		have, err := s.namesIn(dad)
		if err != nil {
			return nil, "", err
		}
		taken := func(n string) bool { return have[strings.ToLower(n)] }
		for _, at := range atts {
			b, err := s.readAttachment(engID, sr.Dir, "attachments/"+at.Name, 0)
			if err != nil {
				return nil, "", fmt.Errorf("%w: attachment %s of %s can't be read", ErrInvalidValue, at.Name, srcID)
			}
			n := at.Name
			if taken(n) {
				n = FreeName(srcID+"-"+n, taken)
				renames[at.Name] = n
			}
			have[strings.ToLower(n)] = true
			files[path.Join(dad, n)] = b
		}
		for _, sec := range sr.F.Sections {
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
				return nil, "", &SectionError{sec.Name, err}
			}
			f.SetSection(sec.Name, merged)
		}
		assets := slices.Clone(f.Meta.Assets)
		add := sr.F.Meta.Assets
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
				return nil, "", err
			}
		}
		if err := mergeReferences(f, sr.F.Meta); err != nil {
			return nil, "", err
		}
		if err := mergeFinders(f, sr.F.Meta); err != nil {
			return nil, "", err
		}
		if err := mergeAuthors(f, sr.F.Meta); err != nil {
			return nil, "", err
		}
		// git has no commit for a source with nothing to move
		if b := f.Bytes(); len(files) > 0 || !bytes.Equal(b, before) {
			files[findingPath(engID, ref.Dir)] = b
		}
		return files, "merge " + srcID, nil
	})
	return srcID, err
}
