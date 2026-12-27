package store

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// MaxAttachment is the largest file a finding may get as an attachment.
const MaxAttachment = 10 << 20

// ErrTooLarge rejects an attachment over MaxAttachment.
var ErrTooLarge = fmt.Errorf("%w: larger than 10 MB", ErrInvalidValue)

// Attachment is one file in a finding's attachments/ folder.
type Attachment struct {
	Name    string
	Size    int64
	Image   bool
	ModTime time.Time // changes when the file is replaced (redacted)
	// HasOriginal: an earlier version of this file is in the git history
	// (it was redacted after its commit, and not purged since)
	HasOriginal bool
	Evidence    bool   // the git file is a pointer; Size is that of the bytes, Image is false
	SHA256      string // evidence only
	Purged      bool   // evidence whose bytes the engagement does not hold
}

func attachDir(eng, dir string) string {
	return path.Join("engagements", eng, "findings", dir, "attachments")
}

// Attachments lists the finding's attachments, sorted by name.
func (s *Store) Attachments(engID, dir string) ([]Attachment, error) {
	fid := ""
	if ref, err := s.Finding(engID, dir); err == nil {
		fid = ref.F.Meta.ID
	}
	return s.attachments(engID, dir, fid)
}

// AttachmentsOf is Attachments of a finding already read.
func (s *Store) AttachmentsOf(ref FindingRef) ([]Attachment, error) {
	fid := ""
	if ref.F != nil {
		fid = ref.F.Meta.ID
	}
	return s.attachments(ref.EngID, ref.Dir, fid)
}

// AttachmentsHash identifies dir's attachments as they are on disk (names,
// sizes and times; a replaced file gets a new time): a sign-off is for the
// files the page showed too (TransitionSeen). It reads no database, so it
// runs inside a transaction.
func (s *Store) AttachmentsHash(engID, dir string) (string, error) {
	as, err := s.attachments(engID, dir, "")
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, a := range as {
		b.WriteString(a.Name + "\x00" + strconv.FormatInt(a.Size, 10) + "\x00" + strconv.FormatInt(a.ModTime.UnixNano(), 10) + "\x01")
	}
	return BodyHash(b.String()), nil
}

// attachments lists dir's attachments; fid ("" = unknown) finds the ones
// whose original is still in history.
func (s *Store) attachments(engID, dir, fid string) ([]Attachment, error) {
	if !ValidID(engID) || !ValidID(dir) {
		return nil, ErrNotFound
	}
	return s.listAttachments(attachDir(engID, dir), engID, fid, func(a *Attachment) { s.fillEvidence(engID, dir, a) })
}

// listAttachments lists the files of the attachments folder ad; fid is what
// their redaction marks are under ("" = unknown), fill, when set, completes
// each one.
func (s *Store) listAttachments(ad, engID, fid string, fill func(*Attachment)) ([]Attachment, error) {
	ents, err := s.readDir(ad)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	marked := map[string]bool{}
	if s.db != nil && fid != "" {
		if marked, err = s.db.Unpurged(engID, fid); err != nil {
			return nil, err
		}
	}
	var out []Attachment
	for _, e := range ents {
		if !e.Type().IsRegular() || !attachmentRe.MatchString("attachments/"+e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		a := Attachment{Name: e.Name(), Size: info.Size(), Image: s.isPicture(path.Join(ad, e.Name())), ModTime: info.ModTime(), HasOriginal: marked[e.Name()]}
		if fill != nil {
			fill(&a)
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// isPicture reports whether the file p is a picture. Its first bytes say so, as
// they do at an upload and in the exports: a text can be called x.png, and an
// earlier version stored a picture under any name.
func (s *Store) isPicture(p string) bool {
	f, err := s.root.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, 512) // what http.DetectContentType looks at
	n, _ := io.ReadFull(f, head)
	return strings.HasPrefix(AttachmentType(head[:n]), "image/")
}

// AttachmentType is the media type an attachment is accepted and served
// as: an image type, text/plain, or "" (not accepted).
func AttachmentType(data []byte) string {
	t := http.DetectContentType(data)
	switch {
	case slices.Contains([]string{"image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp"}, t):
		return t
	case strings.HasPrefix(t, "text/"):
		return "text/plain; charset=utf-8"
	}
	return ""
}

// deviceName is a name that Windows keeps for a device, whatever ending it has:
// a clone with such a file cannot be checked out there.
var deviceName = regexp.MustCompile(`(?i)^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)`)

// SafeName turns an uploaded file name into an attachment name: its base
// name with only letters, digits, dot, dash and underscore, starting with a
// letter or digit, with no two dots in a row and none at the end, which
// Windows drops. The name of a device gets file- before it.
func SafeName(name string) string {
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	var b strings.Builder
	dash, dot := false, false
	for _, r := range name {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_'
		if r == '.' && dot {
			continue
		}
		dot = r == '.'
		if ok {
			b.WriteRune(r)
			dash = false
		} else if !dash {
			b.WriteByte('-')
			dash = true
		}
	}
	out := strings.TrimRight(strings.TrimLeft(b.String(), "-._"), ".")
	if deviceName.MatchString(out) {
		out = "file-" + out
	}
	if len(out) > 80 {
		ext := path.Ext(out)
		if len(ext) > 10 {
			ext = ""
		}
		out = strings.TrimRight(out[:80-len(ext)], ".") + ext
	}
	if out == "" {
		out = "file"
	}
	return out
}

// FreeName is name, or name with -2, -3… before the extension, whichever
// taken does not hold.
func FreeName(name string, taken func(string) bool) string {
	if !taken(name) {
		return name
	}
	ext := path.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 2; ; i++ {
		if n := stem + "-" + strconv.Itoa(i) + ext; !taken(n) {
			return n
		}
	}
}

// AttachmentMD is the Markdown that shows (image) or links (any other file)
// the attachment name of a finding's section.
func AttachmentMD(name string, image bool) string {
	if image {
		return "![" + name + "](attachments/" + name + ")"
	}
	return "[" + name + "](attachments/" + name + ")"
}
