package docs

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// No tracked file names the private plan or its item numbers: comments and
// pages say what the code does. .gitignore keeps the plan out of git by its
// name, and the guards name the words they look for.
func TestNoPlanReferences(t *testing.T) {
	out, err := exec.Command("git", "-C", "..", "ls-files", "-z").Output()
	if err != nil {
		t.Skip("not in a git work tree")
	}
	item := regexp.MustCompile(`(^|[^A-Za-z0-9_])(pre1|L\.[1-9])([^0-9A-Za-z]|$)`)
	// a code in a comment, such as (Q12) or "// D28: "; tests may keep theirs
	code := regexp.MustCompile(`\((D[0-9]{1,2}|[KMQR][0-9]{1,2})[:)]|(//|/\*)[- ]*(D[0-9]{1,2}|[KMQR][0-9]{1,2}):`)
	skip := map[string]bool{".gitignore": true, "docs/docs_test.go": true, "docs/planrefs_test.go": true}
	for _, name := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		if skip[name] || !textFile(name) {
			continue
		}
		b, err := os.ReadFile("../" + name)
		if err != nil {
			continue // removed in the work tree
		}
		for i, l := range strings.Split(string(b), "\n") {
			if m := item.FindStringSubmatch(l); m != nil {
				t.Errorf("%s:%d names %q of the plan: %s", name, i+1, m[2], strings.TrimSpace(l))
			}
			if m := code.FindString(l); m != "" && !strings.HasSuffix(name, "_test.go") {
				t.Errorf("%s:%d has the plan code %q, which nobody can look up: %s", name, i+1, m, strings.TrimSpace(l))
			}
		}
	}
}

// textFile is a file of code or text the guard reads.
func textFile(name string) bool {
	for _, ext := range []string{".go", ".md", ".yml", ".yaml", ".js", ".html", ".css", ".txt", ".latex", ".lua", ".sh"} {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return name == "Dockerfile" || name == "NOTICE"
}
