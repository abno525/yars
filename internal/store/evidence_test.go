package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"image/color"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pointerTo is the pointer of data.
func pointerTo(data []byte) Pointer {
	h := sha256.Sum256(data)
	return Pointer{SHA256: hex.EncodeToString(h[:]), Size: int64(len(data))}
}

// holdBytes puts data where engagement e keeps the bytes of p.
func holdBytes(t *testing.T, dir, e string, p Pointer, data []byte) string {
	t.Helper()
	f := filepath.Join(dir, ".yars", "evidence", e, p.SHA256)
	if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestPointerRoundTrip(t *testing.T) {
	for _, p := range []Pointer{pointerTo([]byte("x")), {SHA256: strings.Repeat("0a", 32), Size: 1 << 40}} {
		b := p.Bytes()
		if want := "version https://git-lfs.github.com/spec/v1\noid sha256:" + p.SHA256 + "\nsize "; !strings.HasPrefix(string(b), want) || len(b) > maxPointer {
			t.Fatalf("pointer file (%d bytes):\n%s", len(b), b)
		}
		if got, ok, err := ParsePointer(b); got != p || !ok || err != nil {
			t.Fatalf("%+v read as %+v %v %v", p, got, ok, err)
		}
	}
}

// A file that starts as a pointer and is none is refused, not taken for a
// text: what it points at would be lost without a word.
func TestParsePointerRefuses(t *testing.T) {
	const version = "version https://git-lfs.github.com/spec/v1\n"
	oid := "oid sha256:" + strings.Repeat("ab", 32) + "\n"
	for name, body := range map[string]string{
		"uppercase hex":      version + "oid sha256:" + strings.Repeat("AB", 32) + "\nsize 5\n",
		"short oid":          version + "oid sha256:" + strings.Repeat("ab", 31) + "\nsize 5\n",
		"another hash":       version + "oid sha512:" + strings.Repeat("ab", 32) + "\nsize 5\n",
		"no size line":       version + oid,
		"no size":            version + oid + "size \n",
		"size 0":             version + oid + "size 0\n",
		"a leading zero":     version + oid + "size 012\n",
		"a sign":             version + oid + "size +5\n",
		"over 1 TiB":         version + oid + "size 1099511627777\n",
		"past 64 bits":       version + oid + "size 99999999999999999999\n",
		"a fourth line":      version + oid + "size 5\next x\n",
		"no last line break": version + oid + "size 5",
		"CRLF":               strings.ReplaceAll(version+oid+"size 5\n", "\n", "\r\n"),
		"the first line":     version,
		"over 200 bytes":     version + oid + "size 5\n" + strings.Repeat("\n", maxPointer),
	} {
		p, ok, err := ParsePointer([]byte(body))
		if ok || !errors.Is(err, ErrInvalidValue) || p != (Pointer{}) {
			t.Errorf("%s: %+v %v %v", name, p, ok, err)
		}
		if err != nil && !strings.Contains(err.Error(), "the evidence pointer does not parse") {
			t.Errorf("%s: the words are %q", name, err)
		}
	}
}

func TestParsePointerIgnoresOtherText(t *testing.T) {
	for _, body := range []string{
		"GET / HTTP/1.1\r\nHost: x\r\n\r\n", "", "version 1\n",
		"version https://git-lfs.github.com/spec/v1 is the first line of a pointer\n",
		"# notes\nversion https://git-lfs.github.com/spec/v1\n",
	} {
		if p, ok, err := ParsePointer([]byte(body)); ok || err != nil || p != (Pointer{}) {
			t.Errorf("%q: %+v %v %v", body, p, ok, err)
		}
	}
}

func TestIsEvidence(t *testing.T) {
	for name, head := range map[string]string{
		"PDF":                  "%PDF-1.7\n%\xe2\xe3\xcf\xd3\n",
		"pcap":                 "\xd4\xc3\xb2\xa1\x02\x00\x04\x00",
		"pcap, big endian":     "\xa1\xb2\xc3\xd4\x00\x02\x00\x04",
		"pcap, ns":             "\x4d\x3c\xb2\xa1\x02\x00\x04\x00",
		"pcap, ns, big endian": "\xa1\xb2\x3c\x4d\x00\x02\x00\x04",
		"pcapng":               "\x0a\x0d\x0d\x0a\x1c\x00\x00\x00\x4d\x3c\x2b\x1a\x01\x00\x00\x00",
		"pcapng, big endian":   "\x0a\x0d\x0d\x0a\x00\x00\x00\x1c\x1a\x2b\x3c\x4d\x00\x01\x00\x00",
		"ZIP":                  "PK\x03\x04\x14\x00\x00\x00",
		"MP4":                  "\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isommp42",
		"MOV":                  "\x00\x00\x00\x14ftypqt  \x20\x05\x03\x00qt  ",
		"WebM":                 "\x1a\x45\xdf\xa3\x9f\x42\x86\x81\x01",
	} {
		if !isEvidence([]byte(head)) {
			t.Errorf("%s is not taken", name)
		}
	}
	for name, head := range map[string]string{
		"PNG":                     string(pngBytes(t, color.White)),
		"text":                    "GET / HTTP/1.1\r\nHost: x\r\n\r\n",
		"text after blank lines":  "\n\r\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n",
		"pcapng's first four":     "\x0a\x0d\x0d\x0a",
		"ELF":                     "\x7fELF\x02\x01\x01\x00",
		"HEIC":                    "\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1heic",
		"AVIF":                    "\x00\x00\x00\x1cftypavif\x00\x00\x00\x00avifmif1miaf",
		"an empty ZIP":            "PK\x05\x06\x00\x00\x00\x00",
		"a QuickTime brand alone": "qt  ",
		"nothing":                 "",
	} {
		if isEvidence([]byte(head)) {
			t.Errorf("%s is taken", name)
		}
	}
}

func TestEvidenceMaxFollowsConfig(t *testing.T) {
	s, _ := newStore(t)
	if n := s.EvidenceMax(); n != 200<<20 {
		t.Fatalf("default %d", n)
	}
	c := s.Config()
	c.Attachments.EvidenceMaxMB = 500
	s.SetConfig(c)
	if n := s.EvidenceMax(); n != 500<<20 {
		t.Fatalf("after the configuration is applied: %d", n)
	}
	// a configuration built by hand sets none
	c.Attachments.EvidenceMaxMB = 0
	s.SetConfig(c)
	if n := s.EvidenceMax(); n != 200<<20 {
		t.Fatalf("not set: %d", n)
	}
}

func TestEvidenceHeld(t *testing.T) {
	dir := t.TempDir()
	data := []byte("%PDF-1.7 held")
	p := pointerTo(data)
	f := holdBytes(t, dir, eng, p, data)
	if !EvidenceHeld(dir, eng, p) {
		t.Fatal("held bytes are not found")
	}
	linked, folder := pointerTo([]byte("linked")), pointerTo([]byte("folder"))
	linked.Size = p.Size // the size of what the link leads to
	if err := os.Symlink(f, filepath.Join(filepath.Dir(f), linked.SHA256)); err != nil {
		t.Fatal(err)
	}
	fp := filepath.Join(filepath.Dir(f), folder.SHA256)
	if err := os.Mkdir(fp, 0o700); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(fp); err != nil {
		t.Fatal(err)
	} else {
		folder.Size = fi.Size()
	}
	// files a path that is not checked would reach
	users := []byte("- username: alice\n")
	if err := os.WriteFile(filepath.Join(dir, ".yars", "users.yaml"), users, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".yars", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".yars", "x", p.SHA256), data, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		eng string
		p   Pointer
	}{
		"a wrong size":       {eng, Pointer{p.SHA256, p.Size + 1}},
		"no file":            {eng, pointerTo([]byte("other"))},
		"another engagement": {"beta", p},
		"a symlink":          {eng, linked},
		"a folder":           {eng, folder},
		"engagement ../x":    {"../x", p},
		"no engagement":      {"", p},
		"hash ../../users":   {eng, Pointer{"../../users.yaml", int64(len(users))}},
		"no hash":            {eng, Pointer{"", p.Size}},
	} {
		if EvidenceHeld(dir, c.eng, c.p) {
			t.Errorf("%s: held", name)
		}
	}
}
