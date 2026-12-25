package store

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// MaxAttachment is the largest file a finding may get as an attachment.
const MaxAttachment = 10 << 20

// ErrTooLarge rejects an attachment over MaxAttachment.
var ErrTooLarge = fmt.Errorf("%w: larger than 10 MB", ErrInvalidValue)

// EventMerge is the chat event of a finding another one was merged into
// (its text is the merged finding's ID).
const EventMerge = "merge"

// EventMove is the chat event of a finding that came from another engagement.
// It has no text: not everybody who reads it may know that engagement.
const EventMove = "move"

// AssetsHash identifies the asset list for optimistic concurrency. A row's
// result counts when it has one: a list without results keeps the hash it had
// before there were any.
func AssetsHash(m finding.Meta) string {
	var b strings.Builder
	for _, a := range m.Assets {
		b.WriteString(a.Host + "\x00" + a.URL + "\x00" + a.Port + "\x00" + a.Note)
		if a.Result != "" {
			b.WriteString("\x00" + a.Result)
		}
		b.WriteString("\x01")
	}
	return BodyHash(b.String())
}

// withoutResults is rows without their retest results; had: one had any.
func withoutResults(rows []finding.Asset) (out []finding.Asset, had bool) {
	out = slices.Clone(rows)
	for i := range out {
		had = had || out[i].Result != ""
		out[i].Result = ""
	}
	return out, had
}

// CleanAssets trims the rows, drops empty ones (one with nothing but a result
// too) and checks the rest: a host or URL is required, a port is 1–65535, a
// URL has a scheme and host, a result is one of workflow.RetestResults, and no
// field spans lines.
func CleanAssets(list []finding.Asset) ([]finding.Asset, error) {
	var out []finding.Asset
	for i, a := range list {
		a = finding.Asset{Host: strings.TrimSpace(a.Host), URL: strings.TrimSpace(a.URL), Port: strings.TrimSpace(a.Port), Note: strings.TrimSpace(a.Note), Result: strings.TrimSpace(a.Result)}
		if a == (finding.Asset{Result: a.Result}) {
			continue
		}
		bad := func(why string) error { return fmt.Errorf("%w: asset %d: %s", ErrInvalidValue, i+1, why) }
		for _, v := range []string{a.Host, a.URL, a.Port, a.Note} {
			if strings.ContainsAny(v, "\r\n") || len(v) > 2000 {
				return nil, bad("one line, at most 2000 characters")
			}
		}
		if a.Host == "" && a.URL == "" {
			return nil, bad("a host or URL is required")
		}
		if a.Port != "" {
			if n, err := strconv.Atoi(a.Port); err != nil || n < 1 || n > 65535 {
				return nil, bad("port must be 1–65535")
			}
		}
		if a.URL != "" {
			if u, err := url.Parse(a.URL); err != nil || u.Scheme == "" || u.Host == "" {
				return nil, bad("URL needs a scheme and host")
			}
		}
		if a.Outcome() != a.Result {
			return nil, bad("retest result must be " + workflow.RetestResultsText())
		}
		out = append(out, a)
	}
	return out, nil
}

// UpdateAssets replaces the finding's asset list. A non-empty base must
// match AssetsHash of the current list, else ErrConflict.
func (s *Store) UpdateAssets(engID, dir string, list []finding.Asset, base string, a Actor) error {
	return s.editPart(engID, dir, AssetsEdit{Rows: list, Base: base}, a)
}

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
		a := Attachment{Name: e.Name(), Size: info.Size(), Image: imageName(e.Name()), ModTime: info.ModTime(), HasOriginal: marked[e.Name()]}
		if fill != nil {
			fill(&a)
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func imageName(n string) bool {
	switch strings.ToLower(path.Ext(n)) {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp":
		return true
	}
	return false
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

// SafeName turns an uploaded file name into an attachment name: its base
// name with only letters, digits, dot, dash and underscore, starting with a
// letter or digit, with no two dots in a row.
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
	out := strings.TrimLeft(b.String(), "-._")
	if len(out) > 80 {
		ext := path.Ext(out)
		if len(ext) > 10 {
			ext = ""
		}
		out = out[:80-len(ext)] + ext
	}
	if out == "" {
		out = "file"
	}
	return out
}

// freeName is name, or name with -2, -3… before the extension, whichever
// taken does not hold.
func freeName(name string, taken func(string) bool) string {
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

// changeFiles loads a finding under its engagement's lock, lets fn decide
// which files of the engagement to write (data-dir paths; the finding's
// own file included when it changed), and commits them as one commit
// "<ID>: <msg>". A config.User must be allowed to edit the finding.
func (s *Store) changeFiles(engID, dir string, who Actor, fn func(ref FindingRef) (map[string][]byte, string, error)) (FindingRef, error) {
	return s.changeFilesThen(engID, dir, who, fn, nil, nil)
}

// changeFilesThen is changeFiles; after, when set, runs once the commit is
// made, still under the lock and before the change is announced (a failure
// there is logged: the commit stands). undo, when set, runs under the lock
// when no commit was reported, fn refused or never called included. git can
// report an error for a commit that stands (a timeout): an undo that removes
// something asks HEAD first (dropNewBytes).
func (s *Store) changeFilesThen(engID, dir string, who Actor, fn func(ref FindingRef) (map[string][]byte, string, error), after func(ref FindingRef) error, undo func()) (FindingRef, error) {
	var ev Event
	ref, err := s.changeFilesLocked(engID, dir, who, fn, after, undo, &ev)
	if ev.Kind != "" {
		s.Emit(ev) // after the lock is released
	}
	return ref, err
}

// changeFilesLocked does changeFiles' work under the lock; once it
// committed, *ev is the finding.updated event.
func (s *Store) changeFilesLocked(engID, dir string, who Actor, fn func(ref FindingRef) (map[string][]byte, string, error), after func(ref FindingRef) error, undo func(), ev *Event) (FindingRef, error) {
	if !ValidID(engID) {
		return FindingRef{}, ErrNotFound
	}
	l := s.engLock(engID)
	l.Lock()
	defer l.Unlock()
	committed := false
	defer func() { // before the unlock
		if undo != nil && !committed {
			undo()
		}
	}()
	if err := s.writable(engID); err != nil { // under the lock, as Archive
		return FindingRef{}, err
	}
	head0, _ := s.freshHead(engID)
	ref, _, err := s.read(engID, dir, nil)
	if err != nil {
		return ref, err
	}
	if u, ok := s.actorIn(who, engID); ok && !workflow.CanEdit(u, ref.F.Meta) {
		return ref, &workflow.Denied{Reason: "this finding is " + ref.F.Meta.Status + "; only a director or a lead can edit it"}
	}
	if err := s.notMoving(engID, ref.F.Meta.ID); err != nil { // before fn, which can put evidence in place
		return ref, err
	}
	files, msg, err := fn(ref)
	if err != nil || len(files) == 0 {
		return ref, err
	}
	if err := s.unmoved(engID, head0); err != nil {
		return ref, err
	}
	prev := map[string][]byte{}
	var made []string
	for p, b := range files {
		old, err := s.readFile(p)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return ref, err
		}
		prev[p] = old
		if dirp := path.Dir(p); old == nil {
			if _, err := s.root.Lstat(dirp); err != nil {
				if err := s.root.MkdirAll(dirp, 0o700); err != nil {
					return ref, err
				}
				made = append(made, dirp)
			}
		}
		if err := s.writeFile(p, b); err != nil {
			s.restore(prev, made)
			return ref, err
		}
	}
	fp := findingPath(engID, ref.Dir)
	fid := ref.F.Meta.ID
	textChanged := files[fp] != nil && ApprovalHash(prev[fp]) != ApprovalHash(files[fp])
	// what the database gets for this commit is settled before it, so a stop
	// between the two leaves nothing approved or signed off that was not.
	// A director's edit of an approved finding: the carry is journaled.
	var carry *db.Intent
	if st := ref.F.Meta.Status; textChanged && (st == "complete" || st == "reported") {
		carry = &db.Intent{Kind: db.IntentCarry}
	}
	unjournal, err := s.journal(carry, engID, fid, ApprovalHash(prev[fp]), ApprovalHash(files[fp]))
	if err != nil {
		s.restore(prev, made)
		return ref, err
	}
	// An attachment change of a finding in verification: its sign-offs go
	// first, as a text change's do. ref.Full is the text as it was read
	// under this lock, the one they were given for.
	attach := false
	for p := range files {
		attach = attach || (p != fp && ref.F.Meta.Status == "verification")
	}
	var dropped []string
	var signed []db.Reviewer
	if attach {
		if dropped, signed, err = takeSignOffs(s.db, engID, fid, ref.Full); err != nil {
			unjournal()
			s.restore(prev, made)
			return ref, err
		}
	}
	if err := s.commit(prev, fid+": "+msg, who.GitAuthor(), ""); err != nil {
		for _, d := range made {
			s.root.RemoveAll(d)
		}
		unjournal()
		if berr := putBackSignOffs(s.db, engID, fid, signed); berr != nil {
			s.Log().Error("the sign-offs dropped for a commit that failed are not put back", "eng", engID, "finding", LogID(fid), "err", berr)
		}
		return ref, err
	}
	committed = true
	if s.afterCommit != nil {
		s.afterCommit()
	}
	if after != nil {
		if err := after(ref); err != nil {
			s.Log().Error("after a finding's commit", "eng", engID, "finding", ref.F.Meta.ID, "err", err)
		}
	}
	var serr error
	// the reviewers whose sign-off this commit voided: the ones dropped for
	// the attachments, or, for a text change alone, the ones bound to the old
	// text (with both, the old text is ref.Full, and they are the same)
	voided := dropped
	if !attach && textChanged {
		voided = voidedBy(s.db, engID, fid, ApprovalHash(prev[fp]))
	}
	s.notify(Change{Eng: engID, Fid: ref.F.Meta.ID, Kind: ChangeContent})
	*ev = filesEvent(who.GitAuthor().Name, ref, fp, prev, files)
	ev.Voided, ev.Token = voided, who.GitAuthor().Token
	// a director's edit of a complete or reported finding keeps its approval
	if files[fp] != nil {
		serr = errors.Join(serr, s.carryApproval(ref, ApprovalHash(prev[fp]), ApprovalHash(files[fp])))
	}
	return ref, serr
}

// restore puts back files written before a failure (nil = did not exist)
// and removes folders made for them.
func (s *Store) restore(prev map[string][]byte, made []string) {
	for p, b := range prev {
		if b == nil {
			s.root.Remove(p)
		} else {
			s.writeFile(p, b)
		}
	}
	for _, d := range made {
		s.root.RemoveAll(d)
	}
}

// checkAttachment accepts a file that goes into git.
func checkAttachment(data []byte) error {
	switch {
	case len(data) > MaxAttachment:
		return ErrTooLarge
	case isEvidence(data): // before its type: a short pcap reads as text
		return errKeptOutside
	case AttachmentType(data) == "":
		return errFileType
	}
	return nil
}

// AttachmentMD is the Markdown that shows (image) or links (any other file)
// the attachment name of a finding's section.
func AttachmentMD(name string, image bool) string {
	if image {
		return "![" + name + "](attachments/" + name + ")"
	}
	return "[" + name + "](attachments/" + name + ")"
}

// AddAttachment stores data in the finding's attachments/ folder under a
// safe, free version of name, with a commit, and returns the name used. A
// BMP or WebP picture is stored as a PNG (PNGOf), under a .png name. A text
// that is an evidence pointer is taken only for bytes the engagement holds.
func (s *Store) AddAttachment(engID, dir, name string, data []byte, a Actor) (string, error) {
	if err := checkAttachment(data); err != nil {
		return "", err
	}
	data, converted, err := PNGOf(data)
	if err != nil {
		return "", err
	}
	safe := SafeName(name)
	if converted {
		// before the free name is looked for: shot.webp beside a shot.png
		// becomes shot-2.png
		safe = strings.TrimSuffix(safe, path.Ext(safe)) + ".png"
	}
	_, err = s.changeFiles(engID, dir, a, func(ref FindingRef) (map[string][]byte, string, error) {
		// under the lock: the bytes cannot go between this and the commit
		if err := checkPointer(data, func(p Pointer) bool { return EvidenceHeld(s.repo.Dir, engID, p) }); err != nil {
			return nil, "", err
		}
		ad := attachDir(engID, ref.Dir)
		safe = s.freeAttachment(ad, safe)
		return map[string][]byte{path.Join(ad, safe): data}, "attach " + safe, nil
	})
	return safe, err
}

// freeAttachment is name, or the next version of it that the attachments
// folder ad does not have (freeName).
func (s *Store) freeAttachment(ad, name string) string {
	return freeName(name, func(n string) bool {
		_, err := s.root.Lstat(path.Join(ad, n))
		return err == nil
	})
}

// ReplaceAttachment is RedactAttachment without its report.
func (s *Store) ReplaceAttachment(engID, dir, name string, data []byte, a Actor) error {
	_, err := s.RedactAttachment(engID, dir, name, data, a)
	return err
}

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
				return nil, "", errRedactKind // a version from before a push put another kind of file there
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

// attachBlob is the blob id of the finding's attachment name at its
// engagement's HEAD ("" when there is none).
func (s *Store) attachBlob(engID, dir, name string) (string, error) {
	r, err := s.EngRepo(engID)
	if err != nil {
		return "", err
	}
	return r.BlobAt("HEAD", "findings/"+dir+"/attachments/"+name)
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

// Merge moves finding src into dst as u (a director): src's sections are
// appended to dst's under a "### Merged from <ID>" heading, its assets
// and its references are added to dst's, its attachments are copied (renamed when dst has one of
// the same name), its authors become co-authors of dst (mergeAuthors) and its
// finders dst's (mergeFinders), all in one commit. src is withdrawn first, as a duplicate
// of dst with the reason "merged into <dst ID>", so a second merge of it is
// refused, and so is one into a dst that was withdrawn meanwhile or has
// src's ID; when the commit fails its state is put back. Placeholders left in
// src's sections are to be filled first (mergeFilled). A src with nothing
// to move makes no commit. Then dst gets src's scan issues and a merge event.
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
		return &workflow.Denied{Reason: "only a director or a lead can merge findings"}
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
	s.mergeScanLinks(engID, src, dst)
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

// mergeScanLinks gives dst the scan issues of src, whose assets it has now. The
// caller holds no lock: a pick holds the scan lock and then the engagement's.
// Without it the issues are found through src (mergedInto).
func (s *Store) mergeScanLinks(engID string, src, dst FindingRef) {
	defer s.scanLock(engID)()
	if err := s.db.MergeScanRef(engID, src.Dir, dst.Dir); err != nil {
		s.Log().Error("merge: the scan issues of the source are not the target's", "eng", engID, "finding", dst.F.Meta.ID, "err", err)
	}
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
		for _, at := range atts {
			b, err := s.readAttachment(engID, sr.Dir, "attachments/"+at.Name, 0)
			if err != nil {
				return nil, "", fmt.Errorf("%w: attachment %s of %s can't be read", ErrInvalidValue, at.Name, srcID)
			}
			n := freeName(at.Name, func(n string) bool {
				_, err := s.root.Lstat(path.Join(dad, n))
				return err == nil || files[path.Join(dad, n)] != nil
			})
			if n != at.Name {
				n = freeName(srcID+"-"+at.Name, func(n string) bool {
					_, err := s.root.Lstat(path.Join(dad, n))
					return err == nil || files[path.Join(dad, n)] != nil
				})
				renames[at.Name] = n
			}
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
