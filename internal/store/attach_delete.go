package store

import (
	"path"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/workflow"
)

// DeleteAttachment removes one attachment of the finding, with a commit; the
// git history keeps the file. A file that has to stay for now
// (KeptAttachments) is a *workflow.Denied, one that is not there ErrNotFound.
func (s *Store) DeleteAttachment(engID, dir, name string, a Actor) error {
	_, err := s.changeFiles(engID, dir, a, func(ref FindingRef) (map[string][]byte, string, error) {
		as, err := s.AttachmentsOf(ref)
		if err != nil {
			return nil, "", err
		}
		err = deletable(as, name, func(one []Attachment) (map[string]string, error) { return s.KeptAttachments(ref, one) })
		if err != nil {
			return nil, "", err
		}
		return map[string][]byte{path.Join(attachDir(engID, ref.Dir), name): nil}, "delete " + name, nil
	})
	return err
}

// DeleteReportAttachment is DeleteAttachment for a report picture, which
// everyone on the team may delete, as they may add one.
func (s *Store) DeleteReportAttachment(eng, name string, a Actor) error {
	return s.reportFile(eng, a, "delete", func() (string, []byte, error) {
		as, err := s.ReportAttachments(eng)
		if err != nil {
			return "", nil, err
		}
		err = deletable(as, name, func(one []Attachment) (map[string]string, error) { return s.KeptReportAttachments(eng, one) })
		return name, nil, err
	}, nil)
}

// deletable refuses to delete name of the attachments as: there is none, or
// kept has a reason against it.
func deletable(as []Attachment, name string, kept func([]Attachment) (map[string]string, error)) error {
	i := slices.IndexFunc(as, func(a Attachment) bool { return a.Name == name })
	if i < 0 {
		return ErrNotFound
	}
	why, err := kept(as[i : i+1])
	if err != nil {
		return err
	}
	if w := why[name]; w != "" {
		return &workflow.Denied{Reason: w}
	}
	return nil
}

// KeptAttachments says which of the finding's attachments as cannot be deleted
// for now, each with the reason, in the words of the refusal:
//
//   - the text names it: the report would show a gap;
//   - an earlier version is in the history: a purge goes by the file, so
//     without it nobody could take the original out any more;
//   - it is the last way to evidence the server holds: a purge goes by the
//     pointer.
//
// Who may delete is another question (CanEdit).
func (s *Store) KeptAttachments(ref FindingRef, as []Attachment) (map[string]string, error) {
	kept := keptFiles(as, attachmentsIn(string(ref.F.Bytes())))
	var ways map[string]int // evidence to the number of its pointers, read when it is asked
	for _, a := range as {
		if !a.Evidence || a.Purged || kept[a.Name] != "" {
			continue
		}
		if ways == nil {
			var err error
			if ways, err = s.waysToEvidence(ref); err != nil {
				return nil, err
			}
		}
		if ways[a.SHA256] < 2 {
			kept[a.Name] = "the server holds " + a.Name + "; purge it first"
		}
	}
	return kept, nil
}

// KeptReportAttachments is KeptAttachments for the report pictures as of eng:
// the text is that of the sections the Report tab has.
func (s *Store) KeptReportAttachments(eng string, as []Attachment) (map[string]string, error) {
	var text strings.Builder
	if len(as) > 0 {
		for _, name := range s.Config().ReportSections {
			body, err := s.ReportSection(eng, name)
			if err != nil {
				return nil, err
			}
			text.WriteString(body + "\n")
		}
	}
	return keptFiles(as, attachmentsIn(text.String())), nil
}

// keptFiles are the reasons that every kind of attachment has; named are the
// names the text uses.
func keptFiles(as []Attachment, named map[string]bool) map[string]string {
	kept := map[string]string{}
	for _, a := range as {
		switch {
		case named[a.Name]:
			kept[a.Name] = "the text uses " + a.Name + "; take it out first"
		case a.HasOriginal:
			kept[a.Name] = "an earlier version of " + a.Name + " is in the history; purge it first"
		}
	}
	return kept
}

// attachmentsIn are the names of the attachments that text links or shows. The
// backslashes of Markdown (my\_shot.png) are no part of a name. What ends a
// name can be punctuation (relink): the shorter names count too, as a file too
// many that stays does no harm.
func attachmentsIn(text string) map[string]bool {
	names := map[string]bool{}
	for _, m := range attachLinkRe.FindAllString(strings.ReplaceAll(text, `\`, ""), -1) {
		n := strings.TrimPrefix(m, "attachments/")
		names[n] = true
		for n != "" && strings.ContainsRune("._-", rune(n[len(n)-1])) {
			n = n[:len(n)-1]
			names[n] = true
		}
	}
	return names
}

// waysToEvidence counts, by hash, the pointers from which a purge reaches what
// the server holds of ref's evidence: those of the engagement. For a finding
// that was moved here they are its own, since the bytes its old engagement
// holds are found by its moves alone (purgeBefore).
func (s *Store) waysToEvidence(ref FindingRef) (map[string]int, error) {
	dirs := []string{ref.Dir}
	moved := false
	if s.db != nil {
		from, err := s.db.MovesTo(ref.EngID, ref.F.Meta.ID)
		if err != nil {
			return nil, err
		}
		moved = len(from) > 0
	}
	if !moved {
		var err error
		if dirs, err = s.FindingDirs(ref.EngID); err != nil {
			return nil, err
		}
	}
	ways := map[string]int{}
	for _, d := range dirs {
		as, err := s.attachments(ref.EngID, d, "")
		if err != nil {
			return nil, err
		}
		for _, a := range as {
			if a.Evidence {
				ways[a.SHA256]++
			}
		}
	}
	return ways, nil
}
