package cvss

import (
	"strings"
	"testing"
)

const full40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N"

func TestVersions(t *testing.T) {
	if got := strings.Join(Versions(), " "); got != "3.1 4.0" {
		t.Errorf("versions %q", got)
	}
	// a vector of another version has no metrics, and so none is missing: it
	// is not complete all the same
	v := New("2.0")
	for _, m := range metrics31 {
		v[m.Key] = m.Values[0].Code
	}
	if v.Complete() {
		t.Error("a vector of an unknown version is complete")
	}
	if _, err := Score(v); err == nil {
		t.Error("a vector of an unknown version has a score")
	}
}

func TestMetricsOf(t *testing.T) {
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
