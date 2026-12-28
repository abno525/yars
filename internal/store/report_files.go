package store

import (
	"bytes"
	"fmt"
	"path"
	"strings"
)

// Report pictures are the pictures of the report-level sections. They are
// kept beside the sections, in report/attachments/ of the engagement's repo,
// one folder for all of them, so attachments/<name> is their address in every
// section and in the file itself.

// reportFiles is what the redaction mark of a report picture has in the place
// of a finding's ID: no finding can have it (ValidID takes no slash).
const reportFiles = "report/"

func reportAttachDir(eng string) string { return path.Join(engDir(eng), "report", "attachments") }

// errReportPicture rejects a file that is no picture.
var errReportPicture = fmt.Errorf("%w: report pictures are PNG, JPEG, GIF, WebP or BMP", ErrInvalidValue)

// checkReportPicture accepts the bytes of a report picture.
func checkReportPicture(data []byte) error {
	switch {
	case len(data) > MaxAttachment:
		return ErrTooLarge
	case redactKind(data) != "image":
		return errReportPicture
	}
	return nil
}

// ReportAttachments lists the report pictures of an engagement, sorted by
// name. It takes no lock: a Full ZIP makes the report while it holds the
// engagement's.
func (s *Store) ReportAttachments(eng string) ([]Attachment, error) {
	if _, err := s.Engagement(eng); err != nil {
		return nil, err
	}
	return s.listAttachments(reportAttachDir(eng), eng, reportFiles, nil)
}

// ReadReportAttachment returns a report picture; rel is attachments/<name>,
// as the sections link it. It takes no lock, as ReportAttachments.
func (s *Store) ReadReportAttachment(eng, rel string) ([]byte, error) {
	if !ValidID(eng) || !attachmentRe.MatchString(rel) {
		return nil, ErrNotFound
	}
	return s.readRegular(path.Join(engDir(eng), "report", rel), maxRead)
}

// PictureName is name with the ending of the picture data (a PNG, JPEG or
// GIF): a browser or a computer that gets the file goes by it. The name of any
// other file stays as it is.
func PictureName(name string, data []byte) string {
	ext, want := path.Ext(name), ""
	if len(ext) > 1 && ext[1] >= '0' && ext[1] <= '9' {
		ext = "" // the end of an address or a time (10.0.0.5), not an ending
	}
	switch AttachmentType(data) {
	case "image/png":
		want = ".png"
	case "image/jpeg":
		want = ".jpg"
	case "image/gif":
		want = ".gif"
	}
	if want == "" || strings.EqualFold(ext, want) || want == ".jpg" && strings.EqualFold(ext, ".jpeg") {
		return name
	}
	return strings.TrimSuffix(name, ext) + want
}

// AddReportAttachment stores a picture for the report sections of eng under a
// safe, free version of name that ends as its type does, with a commit, and
// returns the name used. A BMP or WebP picture is stored as a PNG (PNGOf).
func (s *Store) AddReportAttachment(eng, name string, data []byte, a Actor) (string, error) {
	if err := checkReportPicture(data); err != nil {
		return "", err
	}
	data, _, err := PNGOf(data)
	if err != nil {
		return "", err
	}
	name = PictureName(SafeName(name), data)
	err = s.reportFile(eng, a, "attach", func() (string, []byte, error) {
		name, err = s.freeAttachment(reportAttachDir(eng), name)
		return name, data, err
	}, nil)
	if err != nil {
		return "", err
	}
	return name, nil
}

// RedactReportAttachment overwrites the report picture name with a redacted
// copy in a new commit. The original stays in the git history, which is noted
// (the mark, Purge from history). base, when set, is the BodyHash the picture
// must have, else ErrConflict.
func (s *Store) RedactReportAttachment(eng, name, base string, data []byte, a Actor) error {
	if err := checkReportPicture(data); err != nil {
		return err
	}
	// a BMP or WebP copy is stored as a PNG, as an upload is; the name stays
	sent := data
	data, _, err := PNGOf(data)
	if err != nil {
		return err
	}
	unmark := func() {}
	return s.reportFile(eng, a, "redact", func() (string, []byte, error) {
		cur, err := s.ReadReportAttachment(eng, "attachments/"+name)
		switch {
		case err != nil:
			return "", nil, ErrNotFound
		case base != "" && BodyHash(string(cur)) != base:
			return "", nil, ErrConflict
		case redactKind(cur) != "image":
			return "", nil, errRedactKind
		case bytes.Equal(cur, sent), bytes.Equal(cur, data):
			return "", nil, nil // no commit for it, and no original to note
		}
		takeBack, err := s.markRedacted(eng, reportFiles, name, "report/attachments/"+name, a)
		if err != nil {
			return "", nil, err
		}
		unmark = takeBack
		return name, data, nil
	}, func() { unmark() })
}

// reportFile writes one report picture, with the commit "report: <verb>
// <name>". fn runs under the engagement's lock and says which file gets which
// bytes (no name: nothing to do; no bytes: the file goes); undo, when set,
// runs under it too, when the commit is reported as failed.
func (s *Store) reportFile(eng string, a Actor, verb string, fn func() (name string, data []byte, err error), undo func()) error {
	if _, err := s.Engagement(eng); err != nil {
		return err
	}
	l := s.engLock(eng)
	l.Lock()
	defer l.Unlock()
	if _, _, err := s.actorNow(a, eng); err != nil {
		return err
	}
	if err := s.writable(eng); err != nil { // under the lock, as Archive
		return err
	}
	name, data, err := fn()
	if err != nil || name == "" {
		return err
	}
	rel := path.Join(reportAttachDir(eng), name)
	if data == nil {
		if in, err := s.inHead(rel); err != nil {
			return err
		} else if !in { // a stop left it before its commit: git has nothing to remove
			return s.root.Remove(rel)
		}
	}
	err = s.editFile(rel, "report: "+verb+" "+name, a.GitAuthor(), func([]byte) ([]byte, error) { return data, nil })
	if err != nil && undo != nil {
		undo()
	}
	return err
}
