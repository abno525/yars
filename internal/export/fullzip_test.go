package export

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

// evidence is the evidence an engagement holds: the bytes by their SHA-256.
type evidence map[string]string

// add holds data and returns its pointer file.
func (e evidence) add(data string) string {
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(data)))
	e[sum] = data
	return string(store.Pointer{SHA256: sum, Size: int64(len(data))}.Bytes())
}

func (e evidence) open(p store.Pointer) (io.ReadCloser, error) {
	data, ok := e[p.SHA256]
	if !ok || int64(len(data)) != p.Size {
		return nil, store.ErrNotFound
	}
	return io.NopCloser(strings.NewReader(data)), nil
}

// repoWith is a folder with these files.
func repoWith(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte(data), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// beside are the names in the ZIP that are not under acme/, sorted.
func beside(files map[string]string) []string {
	out := slices.DeleteFunc(keys(files), func(n string) bool { return strings.HasPrefix(n, "acme/") })
	slices.Sort(out)
	return out
}

const attDir = "findings/F-001-x/attachments/"

// The evidence is beside the repository, under its finding and its own name,
// and the repository is as git has it: with the pointers. Only a file the
// finding page lists as evidence counts, so no name leads out of the folder.
func TestFullZipHoldsEvidence(t *testing.T) {
	held := evidence{}
	big := strings.Repeat("0123456789abcde\n", 10_000) // over a read of any kind
	cap, pdf := held.add(big), held.add("%PDF-1.7 report")
	repo := map[string]string{
		".git/HEAD":                            "ref: refs/heads/main\n",
		attDir + "cap.pcap":                    cap,
		attDir + "req.txt":                     "GET / HTTP/1.1\r\n\r\n",
		attDir + "broken.pcap":                 cap[:60],
		"findings/F-002-y/attachments/b.pcap":  cap,
		"findings/F-002-y/attachments/r-1.pdf": pdf,
		// no attachments of a finding
		"cap.pcap":                                cap,
		"attachments/cap.pcap":                    cap,
		"findings/F-001-x/cap.pcap":               cap,
		"report/F-001-x/attachments/cap.pcap":     cap,
		"findings/.hidden/attachments/cap.pcap":   cap,
		attDir + "deep/cap.pcap":                  cap,
		attDir + ".cap.pcap":                      cap,
		"findings/F-001-x/Attachments/other.pcap": cap,
	}
	if os.PathSeparator == '/' { // a name to some programs that unpack a ZIP, a path to others
		repo[attDir+`..\..\out.pcap`] = cap
	}
	var buf bytes.Buffer
	if _, err := FullZip(&buf, input(t), repoWith(t, repo), nil, nil, held.open); err != nil {
		t.Fatal(err)
	}
	files := unzip(t, buf.Bytes())
	if got, want := beside(files), []string{"acme-evidence/F-001-x/cap.pcap", "acme-evidence/F-002-y/b.pcap", "acme-evidence/F-002-y/r-1.pdf"}; !slices.Equal(got, want) {
		t.Fatalf("beside the repository: %q, want %q", got, want)
	}
	if files["acme-evidence/F-001-x/cap.pcap"] != big || files["acme-evidence/F-002-y/b.pcap"] != big || files["acme-evidence/F-002-y/r-1.pdf"] != "%PDF-1.7 report" {
		t.Error("the evidence is not what was added")
	}
	for name, data := range repo {
		if files["acme/"+name] != data {
			t.Errorf("%s is not as in the repository: %.80q", name, files["acme/"+name])
		}
	}
	if len(files) != len(repo)+3+1 { // and the report
		t.Errorf("files %v", keys(files))
	}
}

// Purged evidence is left out. The pointer stays and says what was there.
func TestFullZipPurgedIsLeftOut(t *testing.T) {
	held := evidence{}
	gone := evidence{}.add("%PDF-1.7 purged")
	repo := repoWith(t, map[string]string{attDir + "a.pdf": gone, attDir + "b.pdf": held.add("%PDF-1.7 kept")})
	var buf bytes.Buffer
	if _, err := FullZip(&buf, input(t), repo, nil, nil, held.open); err != nil {
		t.Fatal(err)
	}
	files := unzip(t, buf.Bytes())
	if got := beside(files); !slices.Equal(got, []string{"acme-evidence/F-001-x/b.pdf"}) || files["acme/"+attDir+"a.pdf"] != gone {
		t.Fatalf("beside the repository %q; the pointer: %q", got, files["acme/"+attDir+"a.pdf"])
	}
}

// checked is a reader that calls check before each read.
type checked struct {
	io.Reader
	check func()
}

func (c checked) Read(p []byte) (int, error) { c.check(); return c.Reader.Read(p) }

// The lock is held for what is read of the repository, the report's pictures
// included, and for no byte of the evidence, which can be gigabytes.
func TestFullZipEvidenceWithoutLock(t *testing.T) {
	held := evidence{}
	repo := repoWith(t, map[string]string{attDir + "cap.pcap": held.add("a capture")})
	locked, locks, opened, pictures := false, 0, 0, 0
	lock := func() (func(), error) {
		locked, locks = true, locks+1
		return func() { locked = false }, nil
	}
	in := imageInput(t, "https://x.test/x.png")
	picture := in.Attachment
	in.Attachment = func(f *finding.Finding, rel string) ([]byte, bool) {
		if pictures++; !locked {
			t.Error("a picture of the report is read without the lock")
		}
		return picture(f, rel)
	}
	free := func() {
		if locked {
			t.Error("evidence is read under the lock")
		}
	}
	var buf bytes.Buffer
	_, err := FullZip(&buf, in, repo, lock, nil, func(p store.Pointer) (io.ReadCloser, error) {
		opened++
		free()
		src, err := held.open(p)
		return struct {
			io.Reader
			io.Closer
		}{checked{src, free}, src}, err
	})
	if err != nil || locks != 1 || opened != 1 || pictures == 0 || locked {
		t.Fatalf("%v; locked %d times, %d evidence files, %d pictures, still locked: %v", err, locks, opened, pictures, locked)
	}
	if files := unzip(t, buf.Bytes()); files["acme-evidence/F-001-x/cap.pcap"] != "a capture" {
		t.Fatalf("files %v", keys(files))
	}

	// a lock that is not given: nothing is read, and its error comes back
	busy := errors.New("busy")
	buf.Reset()
	if _, err := FullZip(&buf, input(t), filepath.Join(repo, "none"), func() (func(), error) { return nil, busy }, nil, nil); err != busy || buf.Len() != 0 {
		t.Fatalf("a lock that is not given: %v, %d bytes", err, buf.Len())
	}
}

// The workflow state is in the ZIP once: what state gives takes the place of
// the repository's file, and without any the repository's is copied. An
// attachment may have the same name.
func TestFullZipState(t *testing.T) {
	const own, attached = "engagement: acme\narchived:\n  by: dora\n", "a: b\n"
	repo := repoWith(t, map[string]string{store.StateFileName: own, attDir + store.StateFileName: attached})
	locked, calls := false, 0
	lock := func() (func(), error) {
		locked = true
		return func() { locked = false }, nil
	}
	gives := func(b []byte, err error) func() ([]byte, error) {
		return func() ([]byte, error) {
			if calls++; !locked {
				t.Error("the state is read without the lock")
			}
			return b, err
		}
	}
	for name, c := range map[string]struct {
		state func() ([]byte, error)
		calls int
		want  string
	}{
		"as it is now":     {gives([]byte("engagement: acme\n"), nil), 1, "engagement: acme\n"},
		"the repository's": {gives(nil, nil), 1, own},
		"no state":         {nil, 0, own},
	} {
		calls = 0
		var buf bytes.Buffer
		if _, err := FullZip(&buf, input(t), repo, lock, c.state, nil); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if calls != c.calls {
			t.Errorf("%s: asked %d times, want %d", name, calls, c.calls)
		}
		// programs differ in which of two files of one name they unpack, and
		// the map of unzip hides the second
		zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, f := range zr.File {
			if f.Name == "acme/"+store.StateFileName {
				n++
			}
		}
		files := unzip(t, buf.Bytes())
		if got := files["acme/"+store.StateFileName]; n != 1 || got != c.want {
			t.Errorf("%s: %d files, %q, want %q", name, n, got, c.want)
		}
		if got := files["acme/"+attDir+store.StateFileName]; got != attached {
			t.Errorf("%s: the attachment of that name: %q", name, got)
		}
	}

	// a state that is not read: no ZIP without it
	lost := errors.New("database is closed")
	if res, err := FullZip(io.Discard, input(t), repo, lock, gives(nil, lost), nil); err != lost || res.Filename != "" || locked {
		t.Errorf("a state that is not read: %q %v, still locked: %v", res.Filename, err, locked)
	}
}

// Evidence that is there and cannot be read fails the export: a ZIP without it
// would look whole.
func TestFullZipEvidenceError(t *testing.T) {
	repo := repoWith(t, map[string]string{attDir + "cap.pcap": evidence{}.add("a capture")})
	disk := errors.New("input/output error")
	for name, open := range map[string]func(store.Pointer) (io.ReadCloser, error){
		"not opened": func(store.Pointer) (io.ReadCloser, error) { return nil, disk },
		"not read": func(store.Pointer) (io.ReadCloser, error) {
			return io.NopCloser(io.MultiReader(strings.NewReader("a cap"), iotest.ErrReader(disk))), nil
		},
	} {
		if res, err := FullZip(io.Discard, input(t), repo, nil, nil, open); !errors.Is(err, disk) || res.Filename != "" {
			t.Errorf("%s: %q %v", name, res.Filename, err)
		}
	}
	// the file's path holds its hash: the export page and the history do not
	// show it
	_, err := FullZip(io.Discard, input(t), repo, nil, nil, func(p store.Pointer) (io.ReadCloser, error) {
		return io.NopCloser(iotest.ErrReader(&fs.PathError{Op: "read", Path: "/data/.yars/evidence/acme/" + p.SHA256, Err: disk})), nil
	})
	if err == nil || err.Error() != "the evidence is not read: input/output error" {
		t.Errorf("a read that fails: %v", err)
	}
	// nor is a disk that is full a whole ZIP
	full := errors.New("no space left on device")
	if _, err := FullZip(failing{full}, input(t), repo, nil, nil, evidence{}.open); !errors.Is(err, full) {
		t.Errorf("a ZIP that is not written: %v", err)
	}
}

// failing is a writer that takes nothing.
type failing struct{ err error }

func (f failing) Write([]byte) (int, error) { return 0, f.err }

// The size limit is the repository's, as before there was evidence: files of
// any size beside it do not count.
func TestFullZipCapIsTheRepositorys(t *testing.T) {
	old := fullZipMax
	fullZipMax = 64 << 10
	defer func() { fullZipMax = old }()
	noise := make([]byte, 256<<10) // a ZIP cannot make it smaller
	rand.New(rand.NewSource(1)).Read(noise)
	held := evidence{}
	files := map[string]string{attDir + "a.pcap": held.add(string(noise)), attDir + "b.pcap": held.add(string(noise[1:]))}
	var buf bytes.Buffer
	if _, err := FullZip(&buf, input(t), repoWith(t, files), nil, nil, held.open); err != nil {
		t.Fatalf("evidence over the limit: %v", err)
	}
	if got := unzip(t, buf.Bytes()); got["acme-evidence/F-001-x/a.pcap"] != string(noise) || got["acme-evidence/F-001-x/b.pcap"] != string(noise[1:]) {
		t.Fatalf("files %v", keys(got))
	}
	files["findings/F-001-x/pad"] = string(noise)
	if _, err := FullZip(io.Discard, input(t), repoWith(t, files), nil, nil, held.open); err == nil || !strings.HasPrefix(err.Error(), "full export larger than ") {
		t.Fatalf("a repository over the limit: %v", err)
	}
}
