package cvss

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// open40 opens CVSS 4.0 for one test, with a score that is not CVSS.
func open40(t *testing.T) {
	t.Helper()
	t.Cleanup(Stub40(func(v Vector) float64 {
		if v["VC"] == "H" {
			return 9.5
		}
		return 0
	}))
}

const full40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N"

// While this build has no 4.0 score, nothing reads, completes or scores a 4.0
// vector.
func TestClosed40(t *testing.T) {
	if got := strings.Join(Versions(), " "); got != "3.1" {
		t.Errorf("versions %q", got)
	}
	if ms := MetricsOf(V40); ms != nil {
		t.Errorf("metrics %v", ms)
	}
	if got := Version(full40); got != "" {
		t.Errorf("Version = %q", got)
	}
	const refused = "not a CVSS 3.x vector: missing CVSS:3.1/ prefix"
	if _, err := Parse(full40); err == nil || err.Error() != refused {
		t.Errorf("Parse: %v", err)
	}
	if _, err := ParsePartial("CVSS:4.0/AV:N"); err == nil || err.Error() != refused {
		t.Errorf("ParsePartial: %v", err)
	}
	v := New(V40)
	for _, m := range metrics40 {
		v[m.Key] = m.Values[0].Code
	}
	if v.Complete() {
		t.Error("a vector of a closed version is complete")
	}
	if _, err := Score(v); err == nil {
		t.Error("a vector of a closed version has a score")
	}
	if got := Derive(full40, "low"); got != "low" {
		t.Errorf("Derive = %s", got)
	}
}

// What opens 4.0 closes it again, and an open one is scored by its own
// function.
func TestOpen40(t *testing.T) {
	restore := Stub40(func(Vector) float64 { return 9.5 })
	if got := strings.Join(Versions(), " "); got != "3.1 4.0" {
		t.Errorf("versions %q", got)
	}
	if got := Derive(full40, "low"); got != Rating(9.5) {
		t.Errorf("Derive = %s", got)
	}
	if got := Derive("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", "low"); got != "info" {
		t.Errorf("Derive of a 3.1 vector = %s", got)
	}
	restore()
	if got := strings.Join(Versions(), " "); got != "3.1" {
		t.Errorf("versions after it %q", got)
	}
}

func TestMetricsOf(t *testing.T) {
	open40(t)
	for ver, want := range map[string]string{
		V31:   "AV AC PR UI S C I A",
		V40:   "AV AC AT PR UI VC VI VA SC SI SA",
		"2.0": "",
		"":    "",
	} {
		var keys []string
		for _, m := range MetricsOf(ver) {
			keys = append(keys, m.Key)
			if m.Key == versionKey {
				t.Errorf("%s has a metric with the key of the version", ver)
			}
		}
		if got := strings.Join(keys, " "); got != want {
			t.Errorf("%q: %s, want %s", ver, got, want)
		}
	}
	if MetricsOf("2.0") != nil {
		t.Error("an unknown version has metrics")
	}
}

func TestVectorVersion(t *testing.T) {
	open40(t)
	for want, v := range map[string]Vector{
		"CVSS:3.1/AV:N": {"AV": "N"},
		"CVSS:4.0/AV:N": {versionKey: V40, "AV": "N"},
		"CVSS:4.0":      New(V40),
		"CVSS:3.1":      nil,
	} {
		if got := v.String(); got != want {
			t.Errorf("%s, want %s", got, want)
		}
		if v.Empty() == strings.Contains(want, "AV") {
			t.Errorf("%s: empty %v", want, v.Empty())
		}
	}
	v, err := Parse(full40)
	if err != nil || !v.Complete() || v.Version() != V40 {
		t.Fatalf("%v %v", v, err)
	}
	if v.ValueName("UI") != "None" || v.ValueName("VI") != "Low" || v.ValueName("S") != "" {
		t.Errorf("value names %q %q %q", v.ValueName("UI"), v.ValueName("VI"), v.ValueName("S"))
	}
	delete(v, "SA")
	if v.Complete() || v.ValueName("SA") != "" {
		t.Error("ten metrics of eleven are complete")
	}
	if _, err := Score(v); err == nil {
		t.Error("ten metrics of eleven have a score")
	}
}

func TestParse40(t *testing.T) {
	open40(t)
	for _, s := range []string{full40, " cvss:4.0/sa:n/si:n/sc:n/va:n/vi:l/vc:h/ui:n/pr:n/at:n/ac:l/av:n "} {
		v, err := Parse(s)
		if err != nil || v.String() != full40 {
			t.Errorf("Parse(%q) = %v %v", s, v, err)
		}
	}
	for in, want := range map[string]string{
		strings.Replace(full40, "/AT:N", "", 1):             "missing metric AT (Attack Requirements): add AT:N or AT:P",
		full40 + "/AV:N":                                    "duplicate metric AV",
		full40 + "/S:U":                                     "unknown metric S (only base metrics are supported)",
		full40 + "/E:A":                                     "unknown metric E (only base metrics are supported)",
		full40 + "/E:X":                                     "unknown metric E (only base metrics are supported)",
		full40 + "/CVSS:3.1":                                "unknown metric CVSS (only base metrics are supported)",
		strings.Replace(full40, "UI:N", "UI:R", 1):          "invalid value R for UI (User Interaction): use N, P or A",
		"CVSS:3.1/AV:N/AC:L/AT:N/PR:N/UI:N/S:U/C:H/I:H/A:H": "unknown metric AT (only base metrics are supported)",
		"CVSS:2.0/AV:N":                                     "not a CVSS 3.x or 4.0 vector: missing CVSS:3.1/ or CVSS:4.0/ prefix",
	} {
		if _, err := Parse(in); err == nil || err.Error() != want {
			t.Errorf("%s: %v, want %q", in, err, want)
		}
	}
	if got := Version(full40); got != V40 {
		t.Errorf("Version = %q", got)
	}
}

// Only what means the same goes along into the other version.
func TestCarry(t *testing.T) {
	open40(t)
	for _, c := range []struct{ in, to, want string }{
		{"CVSS:3.1/AV:A/AC:H/PR:L/UI:N/S:C/C:H/I:L/A:N", V40, "CVSS:4.0/AV:A/AC:H/PR:L/UI:N/VC:H/VI:L/VA:N"},
		{"CVSS:3.1/AV:A/AC:H/PR:L/UI:R/S:C/C:H/I:L/A:N", V40, "CVSS:4.0/AV:A/AC:H/PR:L/VC:H/VI:L/VA:N"},
		{"CVSS:4.0/AV:P/AC:L/AT:P/PR:H/UI:P/VC:N/VI:L/VA:H/SC:H/SI:H/SA:H", V31, "CVSS:3.1/AV:P/AC:L/PR:H/C:N/I:L/A:H"},
		{full40, V31, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/C:H/I:L/A:N"},
		{full40, V40, full40},
		{"CVSS:3.1/AC:H", V40, "CVSS:4.0/AC:H"},
	} {
		v, err := ParsePartial(c.in)
		if err != nil {
			t.Fatal(err)
		}
		if got := Carry(v, c.to).String(); got != c.want {
			t.Errorf("%s to %s is %s, want %s", c.in, c.to, got, c.want)
		}
		if v.String() != c.in {
			t.Errorf("%s was changed to %s", c.in, v)
		}
	}
	for _, c := range [][3]string{{"AV", V40, "AV"}, {"C", V40, "VC"}, {"I", V40, "VI"}, {"A", V40, "VA"}, {"S", V40, ""}, {"VC", V31, "C"}, {"VI", V31, "I"}, {"VA", V31, "A"}, {"AT", V31, ""}, {"SC", V31, ""}, {"AV", "2.0", ""}} {
		if got := Twin(c[0], c[1]); got != c[2] {
			t.Errorf("Twin(%s, %s) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}

// Only tests open 4.0: no other file names what does.
func TestNobodyOpens40(t *testing.T) {
	files := 0
	for _, top := range []string{"../../cmd", "../../internal"} {
		err := filepath.WalkDir(top, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" || d.Name() == "cvsstest" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || d.Name() == "stub40.go" {
				return nil
			}
			files++
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			for _, im := range f.Imports {
				if strings.Contains(im.Path.Value, "cvsstest") {
					t.Errorf("%s: imports %s, which is for tests", fset.Position(im.Pos()), im.Path.Value)
				}
			}
			ast.Inspect(f, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && id.Name == "Stub40" {
					t.Errorf("%s: names Stub40, which is for tests", fset.Position(id.Pos()))
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files < 100 {
		t.Fatalf("only %d files read", files)
	}
}
