package store

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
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

// CheckReportAttachment accepts a file in report/attachments/ as a push
// brings it: a picture with a plain name that ends as a picture's does (the
// pages and the exports go by the ending), not executable. It does not go
// through CheckAttachment, whose refusals are about a finding's evidence.
func CheckReportAttachment(name string, data []byte, executable bool) error {
	switch {
	case !attachmentRe.MatchString("attachments/" + name):
		return fmt.Errorf("%w: picture names are letters, digits, . _ - directly in report/attachments/ (no folders)", ErrInvalidValue)
	case !imageName(name):
		return fmt.Errorf("%w: a report picture's name ends in .png, .jpg, .jpeg, .gif, .webp or .bmp", ErrInvalidValue)
	case executable:
		return fmt.Errorf("%w: report pictures cannot be executable (chmod -x)", ErrInvalidValue)
	}
	return checkReportPicture(data)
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

// pictureName is name with the ending of the picture data (a PNG, JPEG or
// GIF): the pages and the exports go by the ending, so a PNG called shot.txt
// would be kept and never shown.
func pictureName(name string, data []byte) string {
	ext := path.Ext(name)
	want := ".png"
	switch low := strings.ToLower(ext); AttachmentType(data) {
	case "image/png":
		if low == want {
			return name
		}
	case "image/jpeg":
		if want = ".jpg"; low == want || low == ".jpeg" {
			return name
		}
	case "image/gif":
		if want = ".gif"; low == want {
			return name
		}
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
	name = pictureName(SafeName(name), data)
	err = s.reportFile(eng, a, "attach", func() (string, []byte, error) {
		name = s.freeAttachment(reportAttachDir(eng), name)
		return name, data, nil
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
	data, _, err := PNGOf(data)
	if err != nil {
		return err
	}
	return s.reportFile(eng, a, "redact", func() (string, []byte, error) {
		cur, err := s.ReadReportAttachment(eng, "attachments/"+name)
		switch {
		case err != nil:
			return "", nil, ErrNotFound
		case base != "" && BodyHash(string(cur)) != base:
			return "", nil, ErrConflict
		case redactKind(cur) != "image":
			return "", nil, errRedactKind
		case bytes.Equal(cur, data):
			return "", nil, nil // no commit for it, and no original to note
		}
		return name, data, nil
	}, func() {
		// noted under the lock: a purge waits for it. The name is never logged
		if s.db == nil {
			return
		}
		if err := s.db.NoteRedaction(eng, reportFiles, name, a.GitAuthor().Name); err != nil {
			s.Log().Error("the redaction of a report picture is not noted", "eng", eng, "err", err)
		}
	})
}

// reportFile writes one report picture, with the commit "report: <verb>
// <name>". fn runs under the engagement's lock and says which file gets which
// bytes (no name: nothing to do); after, when set, runs under it too, once the
// commit is made.
func (s *Store) reportFile(eng string, a Actor, verb string, fn func() (name string, data []byte, err error), after func()) error {
	if _, err := s.Engagement(eng); err != nil {
		return err
	}
	l := s.engLock(eng)
	l.Lock()
	defer l.Unlock()
	if err := s.onTeam(a, eng); err != nil {
		return err
	}
	if err := s.writable(eng); err != nil { // under the lock, as Archive
		return err
	}
	name, data, err := fn()
	if err != nil || name == "" {
		return err
	}
	dir := reportAttachDir(eng)
	rel := path.Join(dir, name)
	prev, err := s.readFile(rel)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var made []string // the folders this makes, the inner one first
	for _, d := range []string{dir, path.Dir(dir)} {
		if _, err := s.root.Lstat(d); errors.Is(err, fs.ErrNotExist) {
			made = append(made, d)
		}
	}
	err = s.root.MkdirAll(dir, 0o700)
	if err == nil {
		err = s.writeFile(rel, data)
	}
	if err == nil { // a commit that fails puts the file back
		err = s.commit(map[string][]byte{rel: prev}, "report: "+verb+" "+name, a.GitAuthor(), "")
	}
	if err != nil {
		for _, d := range made {
			s.root.Remove(d) // empty again
		}
		return err
	}
	if after != nil {
		after()
	}
	return nil
}
