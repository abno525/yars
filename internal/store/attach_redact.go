package store

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/workflow"
)

// Redaction is what a redaction did in the retests made from the
// finding's engagement and in theirs, as engagement IDs: the copies
// it redacted too, and those it left holding an earlier version: in an
// archived retest, one locked to the redactor (CanEdit), one the redactor
// cannot see (Hidden: not to be named to them), or the change failed
// there (logged). A copy changed since the retest was made is in none.
type Redaction struct {
	Redacted, Archived, Locked, Hidden, Failed []string
}

// errRedactKind rejects a redacted copy that is another kind of file than
// the one it is for.
var errRedactKind = fmt.Errorf("%w: a redacted copy must be of the same kind", ErrInvalidValue)

// redactKind is "image" or "text", the kinds of file that are redacted; ""
// for any other. Evidence is none, and neither is the pointer git has of it:
// a copy written over that would leave bytes no finding points at.
func redactKind(data []byte) string {
	_, pointer, _ := ParsePointer(data)
	switch t := AttachmentType(data); {
	case t == "" || pointer || isEvidence(data):
		return ""
	case strings.HasPrefix(t, "image/"):
		return "image"
	}
	return "text"
}

// RedactAttachment overwrites an image or a text attachment with a redacted
// copy of the same kind in a new commit; the original stays in the git
// history, which is noted (the mark, Purge from history). Then every
// retest copy of the finding that still holds an earlier version gets the
// redacted copy as well, with a commit and a note of its own, as a's
// change there.
func (s *Store) RedactAttachment(engID, dir, name string, data []byte, a Actor) (Redaction, error) {
	return s.RedactAttachmentAt(engID, dir, name, "", data, a)
}

// RedactAttachmentAt is RedactAttachment of the version whose BodyHash is
// base: another one is ErrConflict. An empty base is not checked.
func (s *Store) RedactAttachmentAt(engID, dir, name, base string, data []byte, a Actor) (Redaction, error) {
	if len(data) > MaxAttachment {
		return Redaction{}, ErrTooLarge
	}
	if _, _, err := ParsePointer(data); err != nil { // half a pointer
		return Redaction{}, err
	}
	if redactKind(data) == "" {
		return Redaction{}, errRedactKind
	}
	// a BMP or WebP copy is stored as a PNG, as an upload is; the name stays
	data, _, err := PNGOf(data)
	if err != nil {
		return Redaction{}, err
	}
	if data == nil {
		data = []byte{} // an empty text: nil would remove the file
	}
	if !attachmentRe.MatchString("attachments/" + name) {
		return Redaction{}, ErrNotFound
	}
	ref, orig, _, err := s.redact(engID, dir, name, base, data, nil, a)
	if err != nil {
		return Redaction{}, err
	}
	if bytes.Equal(orig, data) {
		return Redaction{}, nil
	}
	return s.redactRetests(ref, name, data, a), nil
}

// redact writes data over the finding's attachment name in one commit and
// notes the redaction. base, when set, is the BodyHash the file must have.
// vers, when set (a retest's copy), are the versions (blob ids) the file
// may hold: otherwise (or with no such file) nothing is written and done is
// false. It returns the finding and, without vers, the file replaced.
func (s *Store) redact(engID, dir, name, base string, data []byte, vers map[string]bool, a Actor) (ref FindingRef, old []byte, done bool, err error) {
	ref, err = s.changeFilesThen(engID, dir, a, func(ref FindingRef) (map[string][]byte, string, error) {
		p := path.Join(attachDir(engID, ref.Dir), name)
		cur, rerr := s.ReadAttachment(engID, ref.Dir, "attachments/"+name)
		if vers != nil { // a retest's copy
			if b, err := s.attachBlob(engID, ref.Dir, name); err != nil || !vers[b] {
				return nil, "", err // none, changed since, or redacted already: left alone
			}
			if rerr == nil && redactKind(cur) != redactKind(data) {
				return nil, "", errRedactKind // a version from before another kind of file was put there
			}
			done = true
			return map[string][]byte{p: data}, "redact " + name, nil
		}
		switch {
		case rerr != nil:
			return nil, "", ErrNotFound
		case base != "" && BodyHash(string(cur)) != base:
			return nil, "", ErrConflict
		case redactKind(cur) != redactKind(data):
			return nil, "", errRedactKind
		}
		old, done = cur, true
		if bytes.Equal(cur, data) {
			return nil, "", nil // git has no commit for it, and there is no original to note
		}
		return map[string][]byte{p: data}, "redact " + name, nil
	}, func(ref FindingRef) error {
		// noted under the lock, before the page hears of the change: a purge
		// waits for it, and the live refresh shows the mark
		if s.db == nil {
			return nil
		}
		return s.db.NoteRedaction(engID, ref.F.Meta.ID, name, a.GitAuthor().Name)
	}, nil)
	return ref, old, done && err == nil, err
}

// redactRetests gives every retest copy of src's attachment name that still
// holds a version src had before the redaction the redacted copy data, as
// a's change there (a config.User needs CanEdit, and is not told of a retest
// they cannot see). An archived retest is left as it is.
func (s *Store) redactRetests(src FindingRef, name string, data []byte, a Actor) Redaction {
	var rd Redaction
	fid := src.F.Meta.ID
	vers, err := s.earlierVersions(src.EngID, "findings/"+src.Dir+"/attachments/"+name, fid, name)
	// the attachment's name is never logged: the engagement and finding say where
	if err != nil {
		s.Log().Error("redact an attachment in its retests", "eng", src.EngID, "finding", fid, "err", err)
		return rd
	}
	copies, err := s.retestCopies(src.EngID, fid)
	if err != nil {
		s.Log().Error("redact an attachment in its retests", "eng", src.EngID, "finding", fid, "err", err)
	}
	u, isUser := a.(config.User)
	for _, c := range copies {
		b, err := s.attachBlob(c.EngID, c.Dir, name)
		switch {
		case err != nil:
			s.Log().Error("redact an attachment in a retest", "eng", c.EngID, "finding", LogID(c.Dir), "err", err)
			if isUser && !s.CanSee(u, c.EngID) { // not named to them, failed or not
				rd.Hidden = append(rd.Hidden, c.EngID)
			} else {
				rd.Failed = append(rd.Failed, c.EngID)
			}
			continue
		case !vers[b]: // none, changed since, or redacted already
			continue
		case isUser && !s.CanSee(u, c.EngID):
			rd.Hidden = append(rd.Hidden, c.EngID)
			continue
		case s.Archived(c.EngID):
			rd.Archived = append(rd.Archived, c.EngID)
			continue
		}
		_, _, done, err := s.redact(c.EngID, c.Dir, name, "", data, vers, a)
		var d *workflow.Denied
		switch {
		case errors.Is(err, ErrArchived): // archived meanwhile
			rd.Archived = append(rd.Archived, c.EngID)
		case errors.As(err, &d): // locked: only a director edits it
			rd.Locked = append(rd.Locked, c.EngID)
		case err != nil:
			s.Log().Error("redact an attachment in a retest", "eng", c.EngID, "finding", LogID(c.Dir), "err", err)
			rd.Failed = append(rd.Failed, c.EngID)
		case done:
			rd.Redacted = append(rd.Redacted, c.EngID)
		}
	}
	return rd
}
