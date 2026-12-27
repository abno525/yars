package store

import (
	"html"
	"path"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/db"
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
	held := func(a Attachment) bool { return a.Evidence && !a.Purged && kept[a.Name] == "" }
	if !slices.ContainsFunc(as, held) {
		return kept, nil
	}
	pointers, err := s.evidencePointers(ref.EngID)
	if err != nil {
		return nil, err
	}
	moves, err := s.movesBefore(ref.EngID, ref.F.Meta.ID)
	if err != nil {
		return nil, err
	}
	for _, a := range as {
		if !held(a) {
			continue
		}
		ways := pointers[a.SHA256]
		// the bytes that an engagement it was in before holds are found by its
		// moves alone (purgeBefore): there its own pointers count, not the others'
		if slices.ContainsFunc(moves, func(m db.Move) bool {
			return EvidenceHeld(s.repo.Dir, m.FromEng, Pointer{a.SHA256, a.Size})
		}) {
			ways = slices.DeleteFunc(slices.Clone(ways), func(dir string) bool { return dir != ref.Dir })
		}
		if len(ways) < 2 {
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
// backslashes of Markdown (my\_shot.png) are no part of a name, and an entity
// (my&#95;shot.png) is its character. What ends a name can be punctuation
// (relink): the shorter names count too, as a file too many that stays does no
// harm.
func attachmentsIn(text string) map[string]bool {
	names := map[string]bool{}
	for _, m := range attachLinkRe.FindAllString(strings.ReplaceAll(html.UnescapeString(text), `\`, ""), -1) {
		n := strings.TrimPrefix(m, "attachments/")
		names[n] = true
		for n != "" && strings.ContainsRune("._-", rune(n[len(n)-1])) {
			n = n[:len(n)-1]
			names[n] = true
		}
	}
	return names
}

// evidencePointers are the engagement's pointers to evidence, by hash: for each
// pointer the directory of its finding. One that cannot be read is not counted:
// a pointer too few keeps a file, and the pages of the other findings open.
func (s *Store) evidencePointers(engID string) (map[string][]string, error) {
	dirs, err := s.FindingDirs(engID)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, d := range dirs {
		as, err := s.attachments(engID, d, "")
		if err != nil {
			continue
		}
		for _, a := range as {
			if a.Evidence {
				out[a.SHA256] = append(out[a.SHA256], d)
			}
		}
	}
	return out, nil
}
