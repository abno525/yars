package store

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/abno525/yars/internal/config"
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

// evidenceDir is the data-dir path of the engagement's evidence folder; ""
// for an ID that is not plain.
func evidenceDir(engID string) string {
	if !ValidID(engID) {
		return ""
	}
	return path.Join(".yars", "evidence", engID)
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
