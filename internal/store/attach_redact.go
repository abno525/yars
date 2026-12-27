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
// cannot see (Hidden: not to be named to them), or one that could not be
// read or changed (Failed, logged). A copy changed since the retest was
// made is in none. Unread: which retests there are, or what the file held
// before, could not be read, so none was looked at.
type Redaction struct {
	Redacted, Archived, Locked, Hidden, Failed []string
	Unread                                     bool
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
	sent := data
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
	same := func(cur []byte) bool { return bytes.Equal(cur, sent) || bytes.Equal(cur, data) }
	ref, orig, _, err := s.redact(engID, dir, name, base, data, same, nil, a)
	if err != nil {
		return Redaction{}, err
	}
	if same(orig) {
		data = orig
		// the file is redacted already: a copy that the redaction left (locked,
		// archived, failed) is reached now. A file no redaction wrote is no
		// redacted copy of what a retest has under its name.
		if was, err := s.wroteByRedaction(ref, name); err != nil || !was {
			return Redaction{}, err
		}
	}
	return s.redactRetests(ref, name, data, a), nil
}

// wroteByRedaction reports whether the finding's attachment name, as it is
// now, is what a redaction made of it: its original is in the history still,
// or the last commit that wrote it is one. A purge takes the mark, and a file
// deleted after it leaves its name to another one.
func (s *Store) wroteByRedaction(ref FindingRef, name string) (bool, error) {
	fid := ref.F.Meta.ID
	if s.db != nil {
		if marked, err := s.db.Unpurged(ref.EngID, fid); err != nil || marked[name] {
			return marked[name], err
		}
	}
	r, err := s.EngRepo(ref.EngID)
	if err != nil {
		return false, err
	}
	es, err := r.LogFile("findings/" + ref.Dir + "/attachments/" + name)
	return len(es) > 0 && es[0].Subject == fid+": "+redactMsg(name), err
}

// redactMsg is the message of the commit that redacts name, after the
// finding's ID.
func redactMsg(name string) string { return "redact " + name }

// redact writes data over the finding's attachment name in one commit and
// notes the redaction. base, when set, is the BodyHash the file must have, and
// a file that is the same stays as it is.
// vers, when set (a retest's copy), are the versions (blob ids) the file
// may hold: otherwise (or with no such file) nothing is written and done is
// false. It returns the finding and, without vers, the file replaced.
func (s *Store) redact(engID, dir, name, base string, data []byte, same func(cur []byte) bool, vers map[string]bool, a Actor) (ref FindingRef, old []byte, done bool, err error) {
	unmark := func() {}
	write := func(ref FindingRef) (map[string][]byte, string, error) {
		takeBack, err := s.markRedacted(engID, ref.F.Meta.ID, name, "findings/"+ref.Dir+"/attachments/"+name, a)
		if err != nil {
			return nil, "", err
		}
		done, unmark = true, takeBack
		return map[string][]byte{path.Join(attachDir(engID, ref.Dir), name): data}, redactMsg(name), nil
	}
	ref, err = s.changeFilesUndo(engID, dir, a, func(ref FindingRef) (map[string][]byte, string, error) {
		cur, rerr := s.ReadAttachment(engID, ref.Dir, "attachments/"+name)
		if vers != nil { // a retest's copy
			if b, err := s.attachBlob(engID, ref.Dir, name); err != nil || !vers[b] {
				return nil, "", err // none, changed since, or redacted already: left alone
			}
			if rerr == nil && redactKind(cur) != redactKind(data) {
				return nil, "", errRedactKind // a version from before another kind of file was put there
			}
			return write(ref)
		}
		switch {
		case rerr != nil:
			return nil, "", ErrNotFound
		case base != "" && BodyHash(string(cur)) != base:
			return nil, "", ErrConflict
		case redactKind(cur) != redactKind(data):
			return nil, "", errRedactKind
		}
		old = cur
		if same(cur) {
			return nil, "", nil // git has no commit for it, and there is no original to note
		}
		return write(ref)
	}, func() { unmark() })
	return ref, old, done && err == nil, err
}

// markRedacted notes, before the commit, that name of fid (a finding's ID, or
// reportFiles) is redacted: without the mark no page offers to purge the
// original, so a redaction whose mark cannot be stored is not made. A stop
// between the two leaves a mark too many, which the next purge takes. p is the
// file's path in the engagement's repository. takeBack is for a commit that
// was reported as failed. git can report that of one that stands: the mark
// stays unless HEAD has the file as it was. The caller holds the engagement's
// lock, so a purge waits for both.
func (s *Store) markRedacted(eng, fid, name, p string, a Actor) (takeBack func(), err error) {
	if s.db == nil {
		return func() {}, nil
	}
	r, err := s.EngRepo(eng)
	if err != nil {
		return nil, err
	}
	was, err := r.BlobAt("HEAD", p)
	if err != nil {
		return nil, err
	}
	unnote, err := s.db.NoteRedaction(eng, fid, name, a.GitAuthor().Name)
	if err != nil {
		return nil, fmt.Errorf("the redaction is not noted: %w", err)
	}
	return func() {
		if now, err := r.BlobAt("HEAD", p); err != nil || now != was {
			return
		}
		if err := unnote(); err != nil { // the file's name is never logged
			s.Log().Error("the mark of a redaction that failed is not taken back", "eng", eng, "finding", LogID(fid), "err", err)
		}
	}, nil
}

// redactRetests gives every retest copy of src's attachment name that still
// holds a version src had before the redaction the redacted copy data, as
// a's change there (a config.User needs CanEdit, and is not told of a retest
// they cannot see). An archived retest is left as it is. What cannot be read
// may hold the original: it is reported, never passed over.
func (s *Store) redactRetests(src FindingRef, name string, data []byte, a Actor) Redaction {
	var rd Redaction
	fid := src.F.Meta.ID
	// the attachment's name is never logged: the engagement and finding say where
	copies, unread, err := s.retestCopies(src.EngID, fid)
	var vers map[string]bool
	if err == nil && len(copies)+len(unread) > 0 {
		vers, err = s.earlierVersions(src.EngID, "findings/"+src.Dir+"/attachments/"+name, fid, name)
	}
	if err != nil {
		s.Log().Error("redact an attachment in its retests", "eng", src.EngID, "finding", fid, "err", err)
		return Redaction{Unread: true}
	}
	u, isUser := a.(config.User)
	failed := func(id string, err error) {
		s.Log().Error("redact an attachment in a retest", "eng", id, "finding", fid, "err", err)
		if isUser && !s.CanSee(u, id) { // not named to them, failed or not
			rd.Hidden = append(rd.Hidden, id)
		} else {
			rd.Failed = append(rd.Failed, id)
		}
	}
	for _, id := range unread { // git knows the folder, and what is in it
		dir, err := s.folderOf(id, fid)
		if err != nil {
			failed(id, err)
		} else if dir != "" {
			copies = append(copies, FindingRef{EngID: id, Dir: dir})
		}
	}
	for _, c := range copies {
		b, err := s.attachBlob(c.EngID, c.Dir, name)
		switch {
		case err != nil:
			failed(c.EngID, err)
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
		_, _, done, err := s.redact(c.EngID, c.Dir, name, "", data, nil, vers, a)
		var d *workflow.Denied
		switch {
		case errors.Is(err, ErrArchived): // archived meanwhile
			rd.Archived = append(rd.Archived, c.EngID)
		case errors.As(err, &d): // locked: only a director edits it
			rd.Locked = append(rd.Locked, c.EngID)
		case err != nil:
			failed(c.EngID, err)
		case done:
			rd.Redacted = append(rd.Redacted, c.EngID)
		}
	}
	return rd
}
