package export

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// haveTool reports whether a program that makes or reads real reports is
// installed. With YARS_REPORT_TOOLS set a missing one fails the test: CI's job
// for the reports would else pass without having made one.
func haveTool(t *testing.T, name string) bool {
	t.Helper()
	_, err := exec.LookPath(name)
	if err != nil && os.Getenv("YARS_REPORT_TOOLS") != "" {
		t.Fatalf("%s is not installed, and YARS_REPORT_TOOLS is set", name)
	}
	return err == nil
}

// Without the programs a test of the real reports is skipped, and fails where
// YARS_REPORT_TOOLS asks for them.
func TestReportToolsMissing(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for set, want := range map[string]string{"": "--- SKIP: TestPDFReferences", "1": "--- FAIL: TestPDFReferences"} {
		cmd := exec.Command(self, "-test.v", "-test.run=^TestPDFReferences$")
		cmd.Env = append(os.Environ(), "PATH="+t.TempDir(), "YARS_REPORT_TOOLS="+set)
		out, err := cmd.CombinedOutput()
		if !strings.Contains(string(out), want) || (err != nil) != (set != "") {
			t.Errorf("YARS_REPORT_TOOLS=%q: %v\n%s", set, err, out)
		}
	}
}

// needTools skips the test when one of the programs is not installed
// (haveTool). It returns the path of the first.
func needTools(t *testing.T, names ...string) string {
	t.Helper()
	for _, name := range names {
		if !haveTool(t, name) {
			t.Skip(name + " not installed")
		}
	}
	p, err := exec.LookPath(names[0])
	if err != nil {
		t.Fatal(err)
	}
	return p
}
