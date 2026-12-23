package gitrepo

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Gitlink is the mode of a submodule pointer.
const Gitlink = "160000"

// TreeEntry is one file or submodule pointer of a commit: a file's blob, or
// the commit a pointer names.
type TreeEntry struct{ Mode, ID, Path string }

// NewFile is a file of CommitTree. Without Data, ID names an object the
// repository has already (or, for a Gitlink, a commit it need not have).
type NewFile struct {
	TreeEntry
	Data []byte // the content; nil: ID
}

// Tree lists the files and pointers of rev, sorted as git sorts them.
func (r *Repo) Tree(rev string) ([]TreeEntry, error) {
	out, err := r.run(nil, "ls-tree", "-r", "-z", "--full-tree", rev)
	if err != nil {
		return nil, err
	}
	var es []TreeEntry
	for _, e := range strings.Split(strings.TrimSuffix(out, "\x00"), "\x00") {
		if e == "" { // the empty tree
			continue
		}
		meta, path, ok := strings.Cut(e, "\t")
		f := strings.Fields(meta) // "<mode> <type> <id>"
		if !ok || len(f) != 3 {
			return nil, fmt.Errorf("git ls-tree: bad entry %q", e)
		}
		es = append(es, TreeEntry{Mode: f[0], ID: f[2], Path: path})
	}
	return es, nil
}

// CommitTree commits files, and nothing else, on top of parent ("" for the
// first commit) as the new tip of main. It touches no index and no work tree.
// A parent that is not the tip is an error, and the branch stays. Callers
// must hold whatever serializes writes to this repository.
func (r *Repo) CommitTree(parent string, files []NewFile, msg string, a Author, at time.Time) error {
	stream, err := importStream(parent, files, msg, a, at)
	if err != nil {
		return err
	}
	if _, err := r.runIn(Timeout, nil, bytes.NewReader(stream), "fast-import", "--quiet", "--date-format=raw"); err != nil {
		// a failed import leaves a report with the stream's commands in .git
		reports, _ := filepath.Glob(filepath.Join(r.Dir, ".git", "fast_import_crash_*"))
		for _, p := range reports {
			os.Remove(p)
		}
		return err
	}
	return nil
}

// importStream is CommitTree's commit as git fast-import reads it. Its last
// line says that it is whole: git moves no branch for one that was cut off.
func importStream(parent string, files []NewFile, msg string, a Author, at time.Time) ([]byte, error) {
	if parent != "" && !isHash(parent) {
		return nil, fmt.Errorf("commit: bad parent %q", parent)
	}
	if strings.ContainsAny(a.Name+a.Email, "<>\n\x00") {
		return nil, fmt.Errorf("commit: bad author %q", a.Name)
	}
	var b bytes.Buffer
	b.WriteString("feature done\ncommit refs/heads/main\n")
	fmt.Fprintf(&b, "committer %s <%s> %d +0000\ndata %d\n%s\n", a.Name, a.Email, at.Unix(), len(msg), msg)
	if parent != "" {
		fmt.Fprintf(&b, "from %s\n", parent)
	}
	b.WriteString("deleteall\n")
	for _, f := range files {
		if f.Mode != "100644" && f.Mode != "100755" && f.Mode != Gitlink {
			return nil, fmt.Errorf("commit %q: mode %s", f.Path, f.Mode)
		}
		if f.Path == "" || HasControl(f.Path) {
			return nil, fmt.Errorf("commit %q: a name with a control character, or none", f.Path)
		}
		path := `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(f.Path) + `"`
		if f.Data != nil {
			if f.Mode == Gitlink {
				return nil, fmt.Errorf("commit %q: a pointer has no content", f.Path)
			}
			fmt.Fprintf(&b, "M %s inline %s\ndata %d\n", f.Mode, path, len(f.Data))
			b.Write(f.Data)
			b.WriteByte('\n')
			continue
		}
		if !isHash(f.ID) {
			return nil, fmt.Errorf("commit %q: bad id %q", f.Path, f.ID)
		}
		fmt.Fprintf(&b, "M %s %s %s\n", f.Mode, f.ID, path)
	}
	b.WriteString("done\n")
	return b.Bytes(), nil
}

// HasControl reports whether path has a control character, which CommitTree
// takes in no name.
func HasControl(path string) bool {
	for i := range len(path) {
		if path[i] < 0x20 || path[i] == 0x7f {
			return true
		}
	}
	return false
}

// BlobID is the id git gives content in a repository of format (sha1, sha256).
func BlobID(format string, content []byte) string {
	var h hash.Hash = sha1.New()
	if format == "sha256" {
		h = sha256.New()
	}
	fmt.Fprintf(h, "blob %d\x00", len(content))
	h.Write(content)
	return hex.EncodeToString(h.Sum(nil))
}
