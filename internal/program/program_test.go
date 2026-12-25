package program

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInside(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "rules")
	for _, d := range []string{dir, filepath.Join(dir, "lib"), filepath.Join(root, "rules-old")} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"rules/a.sh", "rules/lib/b.sh", "rules-old/c.sh"} {
		if err := os.WriteFile(filepath.Join(root, f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, to := range map[string]string{"in.sh": "a.sh", "out.sh": "../rules-old/c.sh"} {
		if err := os.Symlink(to, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	for rel, want := range map[string]string{"a.sh": "a.sh", "lib/b.sh": "lib/b.sh", "lib/../a.sh": "a.sh", "in.sh": "a.sh"} {
		if p, err := Inside(dir, rel); err != nil || p != filepath.Join(dir, want) {
			t.Errorf("%s: %s %v", rel, p, err)
		}
	}
	for rel, want := range map[string]error{"../rules-old/c.sh": ErrOutside, "../none.sh": ErrOutside, "..": ErrOutside, "out.sh": ErrOutside,
		filepath.Join(dir, "a.sh"): ErrOutside, "none.sh": fs.ErrNotExist, "..none.sh": fs.ErrNotExist} {
		if p, err := Inside(dir, rel); !errors.Is(err, want) || p != "" {
			t.Errorf("%s: %q %v, want %v", rel, p, err, want)
		}
	}
}

func TestOutput(t *testing.T) {
	o := &Output{Max: 5}
	if _, err := io.Copy(o, strings.NewReader("12345")); err != nil || o.Over || o.String() != "12345" || string(o.Bytes()) != "12345" {
		t.Errorf("at the limit: %v %+v", err, o)
	}
	if _, err := io.Copy(o, strings.NewReader("6")); err == nil || !o.Over || o.String() != "12345" {
		t.Errorf("over it: %v %+v", err, o)
	}
}
