package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// loadText is the configuration of a data folder whose config.yaml is text.
func loadText(t *testing.T, text string) Config {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".yars"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ConfigPath(dir), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(dir)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	return c
}

// The appendices are written in the order of the report sections, read again,
// and taken out of the file with the last one. The rest of the file stays.
func TestAppendicesRoundTrip(t *testing.T) {
	const raw = "# team config\n\nai:\n    provider: openai # local proxy\n    model: gpt\n"
	c := Default()
	c.ReportSections = []string{"Summary", "Tools", "Scope", "Hosts"}
	c.Appendices = []string{"Hosts", "Tools"}
	b, err := SetStructure([]byte(raw), c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "\nappendices:\n    - Tools\n    - Hosts\n") {
		t.Errorf("the file:\n%s", b)
	}
	got := loadText(t, string(b))
	if !slices.Equal(got.Appendices, []string{"Tools", "Hosts"}) {
		t.Errorf("read again: %q", got.Appendices)
	}
	for name, want := range map[string]bool{"Tools": true, "Hosts": true, "Summary": false, "tools": false} {
		if got.Appendix(name) != want {
			t.Errorf("%s is an appendix: %v", name, !want)
		}
	}

	c.Appendices = nil
	without, err := SetStructure(b, c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(without), "appendices") || strings.Contains(string(without), "- Tools\n    - Hosts") {
		t.Errorf("the key stays without an appendix:\n%s", without)
	}
	for _, x := range [][]byte{b, without} {
		if s := string(x); !strings.HasPrefix(s, "# team config\n") || !strings.Contains(s, "provider: openai # local proxy\n") || !strings.Contains(s, "model: gpt\n") {
			t.Errorf("the rest of the file:\n%s", s)
		}
	}
}

// The comment above the first key is the file's: it stays when that key goes.
// One above a later key is about that key and goes with it.
func TestAppendicesKeyTakenOut(t *testing.T) {
	c := Default()
	c.Appendices = nil
	for _, tc := range []struct{ raw, want, gone string }{
		{"# team config\nappendices: [Scope]\n# where we live\nbase_url: https://x\n", "# team config\n# where we live\nbase_url: https://x\n", "appendices"},
		{"# team config\nappendices: [Scope]\nbase_url: https://x\n", "# team config\nbase_url: https://x\n", "appendices"},
		{"# team config\nappendices: [Scope]\n", "# team config\nsections:\n", "appendices"},
		{"# team config\nbase_url: https://x\n# after the findings\nappendices: [Scope]\n", "# team config\nbase_url: https://x\nsections:\n", "after the findings"},
	} {
		b, err := SetStructure([]byte(tc.raw), c)
		if err != nil {
			t.Fatal(err)
		}
		if s := string(b); !strings.HasPrefix(s, tc.want) || strings.Contains(s, tc.gone) {
			t.Errorf("from\n%s\ngot\n%s", tc.raw, s)
		}
	}
}

// A file whose team has no appendix is written as it was before there were
// any: YARS 1.0 refuses a key it does not know.
func TestStructureWithoutAppendicesUnchanged(t *testing.T) {
	const raw = "# team config\nbase_url: https://yars.example # ours\nsections: [A, B]\n"
	const want = `# team config
base_url: https://yars.example # ours
sections:
    - A
    - B
details_rows:
    - Location
severities:
    - critical
    - high
    - medium
    - low
    - info
report_sections:
    - Summary
    - Scope
cvss:
    version: "3.1"
    standard:
        AV: N
        AC: L
        PR: '-'
        UI: '-'
        S: '-'
        C: '-'
        I: '-'
        A: '-'
`
	c := Default()
	c.Sections, c.DetailsRows, c.ReportSections = []string{"A", "B"}, []string{"Location"}, []string{"Summary", "Scope"}
	c.CVSS.Standard = map[string]string{"AV": "N", "AC": "L"}
	b, err := SetStructure([]byte(raw), c)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != want {
		t.Errorf("got\n%s\nwant\n%s", b, want)
	}
}
