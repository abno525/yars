package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// SetMaxRunning writes checks.max_running into config.yaml and keeps every
// other key and the comments; a file without a checks block gets one.
func TestSetMaxRunning(t *testing.T) {
	raw := "# the team's settings\nbase_url: https://yars.example.com # where people open it\nchecks:\n    # how many at once\n    max_running: 4\nsections: [Description, Fix]\n"
	b, err := SetMaxRunning([]byte(raw), 8)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{"# the team's settings", "base_url: https://yars.example.com # where people open it", "# how many at once", "max_running: 8\n", "Description"} {
		if !strings.Contains(s, want) {
			t.Fatalf("lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "max_running: 4") {
		t.Fatalf("the old value stays:\n%s", s)
	}
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, ".yars"), 0o700)
	if err := os.WriteFile(ConfigPath(dir), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err := Load(dir); err != nil || c.Checks.MaxRunning != 8 || c.BaseURL != "https://yars.example.com" {
		t.Fatalf("loaded %+v %v\n%s", c.Checks, err, s)
	}
	for _, in := range []string{"", "base_url: https://x.example\n", "checks:\n"} {
		b, err := SetMaxRunning([]byte(in), 2)
		if err != nil || !strings.Contains(string(b), "checks:\n    max_running: 2\n") {
			t.Fatalf("%q: %v\n%s", in, err, b)
		}
	}
	if _, err := SetMaxRunning([]byte("- a list\n"), 2); err == nil {
		t.Fatal("a file that is no mapping was taken")
	}
}
