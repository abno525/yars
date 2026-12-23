package config

import (
	"maps"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/cvss/cvsstest"
)

// std40 are the usual values of a server in 4.0 that sets none.
var std40 = map[string]string{"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N"}

func TestDefaultStandard(t *testing.T) {
	for version, want := range map[string]map[string]string{
		"3.1": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U"},
		"4.0": std40,
		"2.0": {},
	} {
		got := DefaultStandard(version)
		if got == nil || !maps.Equal(got, want) {
			t.Errorf("%s: %v, want %v", version, got, want)
		}
		got["AV"] = "P" // the caller's own
		if version != "2.0" && DefaultStandard(version)["AV"] != "N" {
			t.Errorf("%s: one map for every caller", version)
		}
	}
}

// A file of a server in 4.0 has the usual values of 4.0 under its own, and
// every metric of the other version it names is refused at once.
func TestLoad40(t *testing.T) {
	cvsstest.Open(t)
	with := func(k, v string) map[string]string {
		m := maps.Clone(std40)
		if m[k] = v; v == "-" {
			delete(m, k)
		}
		return m
	}
	for body, want := range map[string]map[string]string{
		"version: \"4.0\"\n":                                  std40,
		"version: 4.0\n":                                      std40,
		"version: \"4.0\"\n    standard: {SC: N}\n":           with("SC", "N"),
		"version: \"4.0\"\n    standard: {at: \"-\"}\n":       with("AT", "-"),
		"version: \"4.0\"\n    standard: {S: \"-\", AV: A}\n": with("AV", "A"),
	} {
		c, err := Parse([]byte("cvss:\n    " + body))
		if err != nil {
			t.Errorf("%s: %v", body, err)
			continue
		}
		if c.CVSS.Version != "4.0" || !maps.Equal(c.CVSS.Standard, want) {
			t.Errorf("%s: %s with %v, want %v", body, c.CVSS.Version, c.CVSS.Standard, want)
		}
	}
	for body, want := range map[string]string{
		// the file of yars init or Structure of 1.0, the version alone changed
		strings.Replace(init10, `"3.1"`, `"4.0"`, 1):       "config: cvss.standard A, C, I, S: not CVSS 4.0 metrics; remove them",
		strings.Replace(structure10, `"3.1"`, `"4.0"`, 1):  "config: cvss.standard A, C, I, S: not CVSS 4.0 metrics; remove them",
		"cvss:\n  version: \"4.0\"\n  standard: {S: U}\n":  "config: cvss.standard S: not a CVSS 4.0 metric; remove it",
		"cvss:\n  standard: {X: N, AV: Q}\n":               "config: cvss.standard X: not a CVSS 3.1 metric; remove it",
		"cvss:\n  standard: {UI: Q, AV: Z}\n":              `config: cvss.standard AV: invalid value "Z"`,
		"cvss:\n  version: \"4.0\"\n  standard: {UI: R}\n": `config: cvss.standard UI: invalid value "R"`,
	} {
		if _, err := Parse([]byte(body)); err == nil || err.Error() != want {
			t.Errorf("%s: %v, want %s", body, err, want)
		}
	}
	// a server that stays in 3.1 loads as before
	if c, err := Parse([]byte(init10)); err != nil || c.CVSS.Version != "3.1" || len(c.CVSS.Standard) != 8 {
		t.Errorf("the file of 1.0: %v %+v", err, c.CVSS)
	}
}

// Structure writes the usual values of the version alone, so a file moved to
// 4.0 and back loads each time.
func TestSetStructure40(t *testing.T) {
	cvsstest.Open(t)
	raw := []byte("# the team's file\n" + strings.Replace(init10, "cvss:", "cvss: # how we score", 1))
	for _, step := range []struct {
		version string
		std     map[string]string
		keys    string
	}{
		{"4.0", std40, "AV AC AT PR UI VC VI VA SC SI SA"},
		{"3.1", map[string]string{"AV": "A", "S": "U"}, "AV AC PR UI S C I A"},
	} {
		c, err := Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		c.CVSS = CVSSConfig{Version: step.version, Standard: step.std}
		if raw, err = SetStructure(raw, c); err != nil {
			t.Fatal(err)
		}
		s := string(raw)
		got, err := Parse(raw)
		if err != nil || got.CVSS.Version != step.version || !maps.Equal(got.CVSS.Standard, step.std) {
			t.Fatalf("%s: %v %+v\n%s", step.version, err, got.CVSS, s)
		}
		var keys []string
		_, block, _ := strings.Cut(s, "    standard:\n")
		for line := range strings.Lines(block) {
			if !strings.HasPrefix(line, "        ") {
				break
			}
			k, _, _ := strings.Cut(strings.TrimSpace(line), ":")
			keys = append(keys, k)
		}
		if strings.Join(keys, " ") != step.keys {
			t.Errorf("%s: the metrics %v, want %s\n%s", step.version, keys, step.keys, s)
		}
		for _, want := range []string{"# the team's file", "# how we score", "max_running: 4", "Steps to Reproduce"} {
			if !strings.Contains(s, want) {
				t.Errorf("%s: lost %q\n%s", step.version, want, s)
			}
		}
	}
}
