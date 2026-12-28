package store

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// Evidence is an attachment kept outside git: PDF, pcap, ZIP, video and
// large text files. The bytes are in .yars/evidence/<engagement>/<sha256>
// and are never written in place; the finding's attachments/ holds a small
// pointer file, which is what git keeps.

// maxPointer is the most bytes a pointer file has.
const maxPointer = 200

// pointerVersion is the first line of a pointer file.
const pointerVersion = "version https://git-lfs.github.com/spec/v1"

// maxPointed is the largest size a pointer may name (1 TiB).
const maxPointed = 1 << 40

// Pointer is a Git LFS v1 pointer: the bytes' SHA-256 (64 lowercase hex) and size.
type Pointer struct {
	SHA256 string
	Size   int64
}

// Bytes is the pointer file: three lines, each ending in "\n".
func (p Pointer) Bytes() []byte {
	return fmt.Appendf(nil, "%s\noid sha256:%s\nsize %d\n", pointerVersion, p.SHA256, p.Size)
}

var (
	sha256Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	pointerRe = regexp.MustCompile(`^` + regexp.QuoteMeta(pointerVersion) + `\noid sha256:([0-9a-f]{64})\nsize ([1-9][0-9]*)\n$`)
)

// errPointer rejects a file that starts as a pointer and is none.
var errPointer = fmt.Errorf("%w: the evidence pointer does not parse", ErrInvalidValue)

// ParsePointer reads a pointer file. ok is false and err nil for a file that
// does not start with the version line; err (ErrInvalidValue, "the evidence
// pointer does not parse") is for one that does and is not exactly the three
// lines.
func ParsePointer(b []byte) (p Pointer, ok bool, err error) {
	rest, is := bytes.CutPrefix(b, []byte(pointerVersion))
	if !is || len(rest) > 0 && rest[0] != '\n' && rest[0] != '\r' {
		return Pointer{}, false, nil
	}
	if len(b) > maxPointer {
		return Pointer{}, false, errPointer
	}
	m := pointerRe.FindSubmatch(b)
	if m == nil {
		return Pointer{}, false, errPointer
	}
	n, err := strconv.ParseInt(string(m[2]), 10, 64)
	if err != nil || n > maxPointed {
		return Pointer{}, false, errPointer
	}
	return Pointer{SHA256: string(m[1]), Size: n}, true, nil
}

// isEvidence reports whether a file with these first bytes is kept outside
// git. The name plays no part: a .docx is a ZIP, and an .mkv reads as WebM.
func isEvidence(head []byte) bool {
	switch http.DetectContentType(head) {
	case "application/pdf", "application/zip", "video/mp4", "video/webm":
		return true
	}
	at := func(from, to int) string {
		if len(head) < to {
			return ""
		}
		return string(head[from:to])
	}
	switch at(0, 4) {
	case "\xd4\xc3\xb2\xa1", "\xa1\xb2\xc3\xd4", "\x4d\x3c\xb2\xa1", "\xa1\xb2\x3c\x4d": // pcap, in µs and ns
		return true
	case "\x0a\x0d\x0d\x0a": // pcapng: these four alone are line breaks a text may start with
		order := at(8, 12)
		return order == "\x1a\x2b\x3c\x4d" || order == "\x4d\x3c\x2b\x1a"
	}
	return at(4, 12) == "ftypqt  " // MOV; other brands are pictures too (HEIC, AVIF)
}

// EvidenceMax is the largest evidence file in bytes
// (attachments.evidence_max_mb).
func (s *Store) EvidenceMax() int64 {
	n := s.Config().Attachments.EvidenceMaxMB
	if n <= 0 {
		n = config.DefaultEvidenceMaxMB
	}
	return int64(n) << 20
}

// evidenceRoot is the data-dir path of the folder with every engagement's
// evidence.
const evidenceRoot = ".yars/evidence"

// evidenceDir is the data-dir path of the engagement's evidence folder; ""
// for an ID that is not plain.
func evidenceDir(engID string) string {
	if !ValidID(engID) {
		return ""
	}
	return path.Join(evidenceRoot, engID)
}

// evidencePath is the data-dir path of the engagement's bytes with the
// SHA-256 sha; "" for an ID or a hash that is not plain. Every path to
// evidence is made here.
func evidencePath(engID, sha string) string {
	dir := evidenceDir(engID)
	if dir == "" || !sha256Re.MatchString(sha) {
		return ""
	}
	return path.Join(dir, sha)
}

// fillEvidence makes a, listed from the git file's name and size, the
// evidence its file points at; a file that is no pointer, or one that does
// not parse, stays the text file it is.
func (s *Store) fillEvidence(engID, dir string, a *Attachment) {
	if a.Size > maxPointer {
		return
	}
	b, err := s.readFile(path.Join(attachDir(engID, dir), a.Name))
	if err != nil {
		return
	}
	p, ok, _ := ParsePointer(b)
	if !ok {
		return
	}
	a.Evidence, a.Image, a.SHA256, a.Size = true, false, p.SHA256, p.Size
	a.Purged = !EvidenceHeld(s.repo.Dir, engID, p)
}

// checkPointer refuses a file that starts as an evidence pointer when it does
// not parse, or when the engagement does not hold its bytes: it would list as
// evidence nobody can open.
func (s *Store) checkPointer(engID string, data []byte) error {
	p, ok, err := ParsePointer(data)
	if err != nil || !ok {
		return err
	}
	if !EvidenceHeld(s.repo.Dir, engID, p) {
		return fmt.Errorf("%w: evidence sha256:%s… is not on the server; upload the file on the website", ErrInvalidValue, p.SHA256[:4])
	}
	return nil
}

// ErrEvidenceTooLarge rejects a file over the evidence limit.
var ErrEvidenceTooLarge = fmt.Errorf("%w: larger than the evidence limit", ErrInvalidValue)

var (
	// errFileType rejects a file AddFile takes neither into git nor as evidence.
	errFileType = fmt.Errorf("%w: only images, text, PDF, pcap, ZIP and video files can be attached", ErrInvalidValue)
	// errKeptOutside rejects evidence itself where git would keep it.
	errKeptOutside = fmt.Errorf("%w: PDF, pcap, ZIP and video files go up on the website; git keeps a pointer", ErrInvalidValue)
)

// Added is what AddFile stored.
type Added struct {
	Name  string // the free, safe name used
	Image bool   // the Markdown shows it
}

// AddFile stores one file read from r: an image or a text of at most 10 MB in
// git (AddAttachment), any other accepted file outside git with a pointer. An
// error of r comes back wrapped.
func (s *Store) AddFile(engID, dir, name string, r io.Reader, a Actor) (Added, error) {
	return s.AddFileBy(engID, dir, name, r, func() (Actor, error) { return a, nil })
}

// AddFileBy is AddFile by the actor who answers. It is asked once the whole
// file is read, before anything is stored: a large file takes minutes, and an
// account can lose its rights in them. Its error comes back as it is.
func (s *Store) AddFileBy(engID, dir, name string, r io.Reader, who func() (Actor, error)) (Added, error) {
	br := bufio.NewReader(r)
	head, err := br.Peek(512) // what http.DetectContentType looks at
	if err != nil && !errors.Is(err, io.EOF) {
		return Added{}, fmt.Errorf("the file is not read: %w", err)
	}
	if isEvidence(head) {
		return s.addEvidence(engID, dir, name, br, who)
	}
	data, err := io.ReadAll(io.LimitReader(br, MaxAttachment+1))
	if err != nil {
		return Added{}, fmt.Errorf("the file is not read: %w", err)
	}
	kind := AttachmentType(data)
	image := strings.HasPrefix(kind, "image/")
	switch {
	case kind == "":
		return Added{}, errFileType
	case len(data) <= MaxAttachment:
		a, err := who()
		if err != nil {
			return Added{}, err
		}
		got, err := s.AddAttachment(engID, dir, name, data, a)
		if err != nil {
			return Added{}, err
		}
		return Added{Name: got, Image: image}, nil
	case image || s.db == nil:
		return Added{}, ErrTooLarge
	}
	return s.addEvidence(engID, dir, name, io.MultiReader(bytes.NewReader(data), br), who)
}

// evidenceTmp starts the name of a file whose bytes are still coming in.
const evidenceTmp = ".tmp-"

// addEvidence stores the file read from r outside git. It is read into a
// temporary file with no lock held. Then who is asked, and under the
// engagement's lock the bytes are put in place and the pointer is committed,
// in this order: a stop between the two leaves bytes nobody points at, never
// a pointer to nothing.
func (s *Store) addEvidence(engID, dir, name string, r io.Reader, who func() (Actor, error)) (Added, error) {
	if s.db == nil {
		return Added{}, ErrNoDB
	}
	if _, err := s.Finding(engID, dir); err != nil { // before a folder is made for it
		return Added{}, err
	}
	f, tmp, err := s.evidenceTemp(engID)
	if err != nil {
		return Added{}, err
	}
	defer s.root.Remove(tmp) // not there any more once it is in place
	p, err := s.receive(f, r)
	if err != nil {
		return Added{}, err
	}
	a, err := who()
	if err != nil {
		return Added{}, err
	}
	fresh := false // this upload put the bytes in place
	folder, safe := "", SafeName(name)
	_, err = s.changeFilesUndo(engID, dir, a, func(ref FindingRef) (map[string][]byte, string, error) {
		ad := attachDir(engID, ref.Dir)
		folder = ref.Dir
		if safe, err = s.freeAttachment(ad, safe); err != nil {
			return nil, "", err
		}
		if !EvidenceHeld(s.repo.Dir, engID, p) {
			if err := s.root.Rename(tmp, evidencePath(engID, p.SHA256)); err != nil {
				return nil, "", pathless(err)
			}
			fresh = true
		}
		return map[string][]byte{path.Join(ad, safe): p.Bytes()}, "attach " + safe, nil
	}, func() {
		if fresh {
			s.dropNewBytes(engID, folder, safe, p.SHA256)
		}
	})
	if err != nil {
		return Added{}, err
	}
	return Added{Name: safe}, nil
}

// evidenceTemp makes a temporary file in the engagement's evidence folder,
// and the folder. The caller closes the file and removes tmp, its data-dir
// path.
func (s *Store) evidenceTemp(engID string) (f *os.File, tmp string, err error) {
	dir := evidenceDir(engID)
	if err := s.root.MkdirAll(dir, 0o700); err != nil {
		return nil, "", err
	}
	b := make([]byte, 8)
	rand.Read(b) // never fails (crypto/rand)
	tmp = path.Join(dir, evidenceTmp+hex.EncodeToString(b))
	f, err = s.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	return f, tmp, err
}

// receive copies r into the new file f, at most the evidence limit, and
// closes f (Windows cannot rename an open file). It returns the pointer to
// what it wrote.
func (s *Store) receive(f *os.File, r io.Reader) (Pointer, error) {
	defer f.Close()
	limit, h := s.EvidenceMax(), sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, limit+1))
	if err != nil {
		return Pointer{}, fmt.Errorf("the file is not stored: %w", err)
	}
	if n > limit {
		return Pointer{}, ErrEvidenceTooLarge
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return Pointer{}, fmt.Errorf("the file is not stored: %w", err)
	}
	return Pointer{SHA256: hex.EncodeToString(h.Sum(nil)), Size: n}, nil
}

// dropNewBytes removes the bytes an upload put in place when its pointer,
// name in the finding's folder dir, was not committed. git can report an
// error for a commit that stands (a timeout): bytes whose pointer HEAD has
// stay, and so do those of a repository that cannot be read. It runs under
// the engagement's lock.
func (s *Store) dropNewBytes(engID, dir, name, sha string) {
	if b, err := s.attachBlob(engID, dir, name); err != nil || b != "" {
		return
	}
	if err := pathless(s.root.Remove(evidencePath(engID, sha))); err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.Log().Error("attach: the bytes of a file that was not stored are not removed", "eng", engID, "finding", LogID(dir), "err", err)
	}
}

// ErrNotEvidence: the attachment is a git file.
var ErrNotEvidence = errors.New("not evidence")

// pathless is err without the path of the file: the path of evidence holds
// its hash, which no log line has.
func pathless(err error) error {
	var pe *fs.PathError
	var le *os.LinkError // a rename's
	switch {
	case errors.As(err, &pe):
		return pe.Err
	case errors.As(err, &le):
		return le.Err
	}
	return err
}

// evidence is the finding and its attachment name, which has to be evidence
// (ErrNotEvidence), purged or not.
func (s *Store) evidence(engID, dir, name string) (FindingRef, Attachment, error) {
	ref, err := s.Finding(engID, dir)
	if err != nil {
		return ref, Attachment{}, err
	}
	as, err := s.AttachmentsOf(ref)
	if err != nil {
		return ref, Attachment{}, err
	}
	i := slices.IndexFunc(as, func(a Attachment) bool { return a.Name == name })
	switch {
	case i < 0:
		return ref, Attachment{}, ErrNotFound
	case !as[i].Evidence:
		return ref, as[i], ErrNotEvidence
	}
	return ref, as[i], nil
}

// OpenPointer opens the bytes of p the engagement holds (ErrNotFound: none);
// the caller closes them. Only bytes that are not there, or not of p's size,
// are none: what the disk refuses is another error.
func (s *Store) OpenPointer(engID string, p Pointer) (*os.File, error) {
	rel := evidencePath(engID, p.SHA256)
	if rel == "" {
		return nil, ErrNotFound
	}
	f, err := s.root.Open(rel)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("the evidence is not opened: %w", pathless(err))
	}
	if !EvidenceHeld(s.repo.Dir, engID, p) {
		f.Close()
		return nil, ErrNotFound
	}
	return f, nil
}

// OpenEvidence opens an evidence attachment's bytes; the caller closes them.
// Purged, or u may not see the engagement: ErrNotFound. A git file:
// ErrNotEvidence.
func (s *Store) OpenEvidence(engID, dir, name string, u config.User) (*os.File, Attachment, error) {
	if ok, err := s.Sees(u, engID); err != nil || !ok {
		return nil, Attachment{}, cmpErr(err, ErrNotFound)
	}
	ref, a, err := s.evidence(engID, dir, name)
	if err != nil {
		return nil, a, err
	}
	if a.Purged {
		return nil, a, ErrNotFound
	}
	f, err := s.OpenPointer(ref.EngID, Pointer{a.SHA256, a.Size})
	return f, a, err
}

// pointingAt lists the engagement's findings with an attachment that points
// at the bytes sha, held or not.
func (s *Store) pointingAt(engID, sha string) ([]FindingRef, error) {
	refs, err := s.ListFindings(engID)
	if err != nil {
		return nil, err
	}
	var out []FindingRef
	for _, ref := range refs {
		as, err := s.attachments(engID, ref.Dir, "")
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(as, func(a Attachment) bool { return a.Evidence && a.SHA256 == sha }) {
			out = append(out, ref)
		}
	}
	return out, nil
}

// ErrOldCopy: PurgeEvidence purged nothing here, for it could not purge the
// copy that a move left behind. The reason is in the log, and a second purge
// tries again.
var ErrOldCopy = errors.New("the evidence is not purged: a copy of it is left in an engagement the finding was in before; purge it again")

// PurgeEvidence deletes the bytes the attachment points at, for every finding
// of the engagement that points at them. The pointers stay, and nothing is
// committed: the files a sign-off was given for are the same. Directors only;
// not on an archived engagement. It runs under the engagement's lock, so an
// upload of the same bytes is wholly before or after it. Bytes that are gone
// already are no error.
//
// The bytes that a move left in the engagements these findings were in before
// go first (purgeBefore, purgeLost), each under that engagement's lock: when
// one of them fails, the file is still here, and so is its Purge (ErrOldCopy).
// A move leaves only what it could not remove (dropCarried); those of YARS 1.3
// left them all.
func (s *Store) PurgeEvidence(engID, dir, name string, u config.User) error {
	if !workflow.AtLeast(s.In(u, engID), "director") {
		return errPurge
	}
	if s.db == nil {
		return ErrNoDB
	}
	if !ValidID(engID) {
		return ErrNotFound
	}
	may := func() error { return s.leadsNow(u, engID, errPurge) }
	unlock := s.LockEngagement(engID)
	ref, a, losing, err := s.toPurge(engID, dir, name, may)
	unlock()
	if err != nil {
		return err
	}
	left := func(dir string, err error) error {
		if d := (*workflow.Denied)(nil); errors.As(err, &d) {
			return d
		}
		s.Log().Error("evidence is not purged where the finding was before", "eng", engID, "finding", LogID(dir), "err", pathless(err))
		return ErrOldCopy
	}
	for _, l := range losing {
		if err := s.purgeBefore(l, a.SHA256, u, may); err != nil {
			return left(l.Dir, err)
		}
	}
	if err := s.purgeLost(a.SHA256, name, u, may); err != nil {
		return left(ref.Dir, err)
	}
	return s.purgeHere(engID, dir, name, u, may)
}

// toPurge is the evidence that a purge asks for, and the findings that lose
// it. The caller holds the engagement's lock. may asks for the right to purge:
// each step has waited for a lock.
func (s *Store) toPurge(engID, dir, name string, may func() error) (ref FindingRef, a Attachment, losing []FindingRef, err error) {
	if err := may(); err != nil {
		return ref, a, nil, err
	}
	if err := s.writable(engID); err != nil {
		return ref, a, nil, err
	}
	if ref, a, err = s.evidence(engID, dir, name); err != nil {
		return ref, a, nil, err
	}
	// the copy a move is about to delete: its file is in the new engagement too
	if err := s.notMoving(engID, ref.F.Meta.ID); err != nil {
		return ref, a, nil, err
	}
	losing, err = s.pointingAt(engID, a.SHA256)
	return ref, a, losing, err
}

// movesBefore are the moves that brought finding fid to eng, the last one
// first. One can begin and end in the same engagement: the finding came back to
// it, and the one between is deleted.
func (s *Store) movesBefore(eng, fid string) ([]db.Move, error) {
	if s.db == nil {
		return nil, nil
	}
	var out []db.Move
	for seen := map[string]bool{}; !seen[eng+"/"+fid]; { // rows changed by hand can lead in a circle
		seen[eng+"/"+fid] = true
		from, err := s.db.MovesTo(eng, fid)
		if err != nil {
			return nil, err
		}
		if len(from) == 0 || !validPlace(from[0].FromEng, from[0].FromFid, from[0].FromDir) { // or nowhere
			break
		}
		out = append(out, from[0])
		eng, fid = from[0].FromEng, from[0].FromFid
	}
	return out, nil
}

// purgeBefore deletes the bytes sha in each engagement that ref was in before
// it was moved (purgeLeft).
func (s *Store) purgeBefore(ref FindingRef, sha string, u config.User, may func() error) error {
	as, err := s.attachments(ref.EngID, ref.Dir, "")
	if err != nil {
		return err
	}
	name := ""
	if i := slices.IndexFunc(as, func(a Attachment) bool { return a.Evidence && a.SHA256 == sha }); i >= 0 {
		name = as[i].Name
	}
	moves, err := s.movesBefore(ref.EngID, ref.F.Meta.ID)
	if err != nil {
		return err
	}
	return s.purgeLeft(moves, sha, name, u, may)
}

// purgeLost is purgeBefore for the moves whose end is not known, and for those
// before them: the finding can have been moved on to here before the engagement
// between was deleted, and the same bytes are the file. What a finding there
// points at stays.
func (s *Store) purgeLost(sha, name string, u config.User, may func() error) error {
	lost, err := s.db.MovesNowhere()
	if err != nil {
		return err
	}
	for _, m := range lost {
		if !validPlace(m.FromEng, m.FromFid, m.FromDir) {
			continue
		}
		before, err := s.movesBefore(m.FromEng, m.FromFid)
		if err != nil {
			return err
		}
		if err := s.purgeLeft(append(before, m), sha, name, u, may); err != nil {
			return err
		}
	}
	return nil
}

// purgeLeft deletes the bytes sha, name for the audit log, in the engagements
// that moves began in, unless another finding there points at them: those are
// its evidence, with a Purge of their own. An archived one is no exception, for
// no finding of it changes.
func (s *Store) purgeLeft(moves []db.Move, sha, name string, u config.User, may func() error) error {
	for _, m := range moves {
		eng, fid := m.FromEng, m.FromFid
		leaving := "" // the old copy of a move that is not finished points at them still
		if !m.Done {
			leaving = fid
		}
		gone := false
		unlock := s.LockEngagement(eng)
		err := may()
		if err == nil {
			gone, err = s.dropUnused(eng, sha, leaving)
		}
		unlock()
		if err != nil {
			return err
		}
		if !gone {
			continue
		}
		s.Log().Info("evidence purged", "eng", eng, "finding", fid)
		if err := s.db.Audit(u.Username, "attachment.purge", eng+"/"+fid+"/"+name, "evidence"); err != nil {
			return err
		}
	}
	return nil
}

// purgeHere is PurgeEvidence in the engagement itself.
func (s *Store) purgeHere(engID, dir, name string, u config.User, may func() error) error {
	unlock := s.LockEngagement(engID)
	defer unlock()
	ref, a, losing, err := s.toPurge(engID, dir, name, may) // before: there is no way back
	if err != nil {
		return err
	}
	err = s.root.Remove(evidencePath(engID, a.SHA256))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("the evidence is not removed: %w", pathless(err))
	}
	s.Log().Info("evidence purged", "eng", engID, "finding", LogID(ref.Dir), "bytes", a.Size)
	err = s.db.Audit(u.Username, "attachment.purge", engID+"/"+ref.F.Meta.ID+"/"+name, "evidence")
	for _, l := range losing {
		s.notify(Change{Eng: engID, Fid: l.F.Meta.ID, Kind: ChangeContent})
	}
	if err != nil {
		return fmt.Errorf("the evidence is purged, but the audit log does not have it: %w", err)
	}
	return nil
}

// EvidenceHolders says who has the bytes of an evidence attachment: same are
// the engagement's other findings that point at them, which lose them in a
// purge; retests are the findings of the retests made from the engagement
// (and of theirs) that hold their own copy, which stays.
func (s *Store) EvidenceHolders(engID, dir, name string) (same, retests []FindingRef, err error) {
	ref, a, err := s.evidence(engID, dir, name)
	if err != nil {
		return nil, nil, err
	}
	if same, err = s.pointingAt(engID, a.SHA256); err != nil {
		return nil, nil, err
	}
	same = slices.DeleteFunc(same, func(r FindingRef) bool { return r.Dir == ref.Dir })
	rts, err := s.retestsOf(engID)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range rts {
		if !EvidenceHeld(s.repo.Dir, e.ID, Pointer{a.SHA256, a.Size}) {
			continue
		}
		refs, err := s.pointingAt(e.ID, a.SHA256)
		if err != nil {
			return nil, nil, err
		}
		retests = append(retests, refs...)
	}
	return same, retests, nil
}

// linkEvidence gives engagement to its own name for from's bytes of p: a hard
// link, or a copy where the disk has no links. The two can share a file, as
// evidence is never written in place. Bytes from does not hold are no error:
// the pointer reads as purged there too. It takes no lock: a purge of from's
// bytes meanwhile comes wholly before or after.
func (s *Store) linkEvidence(from, to string, p Pointer) error {
	if !EvidenceHeld(s.repo.Dir, from, p) || EvidenceHeld(s.repo.Dir, to, p) {
		return nil
	}
	if err := s.root.MkdirAll(evidenceDir(to), 0o700); err != nil {
		return err
	}
	if s.root.Link(evidencePath(from, p.SHA256), evidencePath(to, p.SHA256)) == nil {
		return nil
	}
	return s.copyEvidence(from, to, p)
}

// copyEvidence copies from's bytes of p for engagement to, through a
// temporary file. Its whole size is asked, not its hash: the copy is as good
// as the link would be, and the system may copy without reading.
func (s *Store) copyEvidence(from, to string, p Pointer) error {
	src, err := s.root.Open(evidencePath(from, p.SHA256))
	if errors.Is(err, fs.ErrNotExist) { // purged since
		return nil
	}
	if err != nil {
		return fmt.Errorf("the evidence is not copied: %w", pathless(err))
	}
	defer src.Close()
	dst, tmp, err := s.evidenceTemp(to)
	if err != nil {
		return err
	}
	defer s.root.Remove(tmp) // not there any more once it is in place
	n, err := io.Copy(dst, src)
	if err == nil && n != p.Size {
		err = io.ErrUnexpectedEOF
	}
	if err = errors.Join(pathless(err), dst.Sync(), dst.Close()); err == nil {
		err = pathless(s.root.Rename(tmp, evidencePath(to, p.SHA256)))
	}
	if err != nil {
		return fmt.Errorf("the evidence is not copied: %w", err)
	}
	return nil
}

// dropEvidence removes the evidence folder of an engagement that is not there
// (yet): a new one with the ID of a deleted one does not get its files.
func (s *Store) dropEvidence(engID string) error {
	if err := s.root.RemoveAll(evidenceDir(engID)); err != nil {
		return fmt.Errorf("the evidence of a deleted engagement %s is not removed: %w", engID, pathless(err))
	}
	return nil
}

// removeEvidenceTemps removes the temporary files of uploads that a stop cut
// off, at the start (Recover): none is under way then. Whole bytes without a
// pointer stay; the same file uploaded again uses them.
func (s *Store) removeEvidenceTemps() {
	engs, err := s.readDir(evidenceRoot)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	errs, n := []error{err}, 0
	for _, e := range engs {
		dir := evidenceDir(e.Name())
		if dir == "" || !e.IsDir() {
			continue
		}
		files, err := s.readDir(dir)
		errs = append(errs, err)
		for _, f := range files {
			if !strings.HasPrefix(f.Name(), evidenceTmp) {
				continue
			}
			if err := s.root.Remove(path.Join(dir, f.Name())); err != nil {
				errs = append(errs, err)
				continue
			}
			n++
		}
	}
	if n > 0 {
		s.Log().Warn("start: files of uploads that a stop cut off were removed", "count", n)
	}
	if err := errors.Join(errs...); err != nil {
		s.Log().Error("start: files of uploads that a stop cut off are not removed", "err", err)
	}
}

// EvidenceHeld reports whether the engagement holds bytes of p: a regular
// file (no link followed) of exactly p.Size. It reads no database.
func EvidenceHeld(dataDir, engID string, p Pointer) bool {
	rel := evidencePath(engID, p.SHA256)
	if rel == "" {
		return false
	}
	fi, err := os.Lstat(filepath.Join(dataDir, filepath.FromSlash(rel)))
	return err == nil && fi.Mode().IsRegular() && fi.Size() == p.Size
}
