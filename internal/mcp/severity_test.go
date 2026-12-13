package mcp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
)

const (
	vec98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" // critical
	vec81 = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H" // high
)

// sevRead is what read_finding gives of the severity of F-001, as sent.
type sevRead struct {
	Severity string            `json:"severity"`
	Rating   *string           `json:"cvss_rating"`
	Bases    map[string]string `json:"field_bases"`
	CVSSBase string            `json:"cvss_base"`
	Theirs   struct {
		Reason *string `json:"severity_reason"`
	} `json:"untrusted"`
}

// overrideFx is newFx with F-001 at 9.8, and what the override tests call:
// read_finding, and a set_field severity with a reason and a base ("" sends
// none).
func overrideFx(t *testing.T) (f *fx, read func() sevRead, set func(u config.User, sev, reason, base string) (map[string]any, bool)) {
	f = newFx(t)
	f.ok(alice, "set_field", f001("field", "cvss", "value", vec98))
	read = func() sevRead {
		t.Helper()
		text, isErr := f.wire(alice, "read_finding", f001())
		var rd sevRead
		if err := json.Unmarshal([]byte(text), &rd); err != nil || isErr {
			t.Fatalf("read_finding: %v %s", err, text)
		}
		return rd
	}
	set = func(u config.User, sev, reason, base string) (map[string]any, bool) {
		t.Helper()
		a := f001("field", "severity", "value", sev)
		if reason != "" {
			a["reason"] = reason
		}
		if base != "" {
			a["base"] = base
		}
		text, isErr := f.call(u, "set_field", a)
		return object(t, "set_field severity", text), isErr
	}
	return f, read, set
}

// is reports whether rd says the severity, the vector's rating and the
// reason ("": the answer has no such field).
func (rd sevRead) is(sev, rating, reason string) bool {
	same := func(p *string, want string) bool {
		return p == nil && want == "" || p != nil && want != "" && *p == want
	}
	return rd.Severity == sev && same(rd.Rating, rating) && same(rd.Theirs.Reason, reason)
}

// With a CVSS vector set_field severity sets another severity than the
// rating, with a reason; the rating itself, or a vector of another rating,
// ends that. read_finding gives the rating, and the reason under untrusted.
func TestMCPOverride(t *testing.T) {
	f, read, set := overrideFx(t)
	if rd := read(); !rd.is("critical", "critical", "") {
		t.Fatalf("without an override: %+v", rd)
	}
	m, isErr := set(alice, "medium", "lab host", "")
	rd := read()
	if isErr || !rd.is("medium", "critical", "lab host") {
		t.Fatalf("medium with a reason: %v, read %+v", m, rd)
	}
	if msg, _ := m["message"].(string); m["base"] != rd.Bases["severity"] || !strings.HasPrefix(msg, "set severity; new base ") {
		t.Errorf("the answer %v, field_bases.severity %q", m, rd.Bases["severity"])
	}
	listed := func(sev string) int {
		t.Helper()
		var rows []map[string]any
		itemsOf(t, f.ok(alice, "list_findings", map[string]any{"engagement": "acme", "severity": sev}), &rows)
		return len(rows)
	}
	if listed("medium") != 1 || listed("critical") != 0 {
		t.Errorf("list_findings: %d medium, %d critical", listed("medium"), listed("critical"))
	}
	for _, reason := range []string{"", " \n"} {
		m, isErr := set(alice, "low", reason, "")
		if msg, _ := m["message"].(string); !isErr || m["code"] != "invalid" || !strings.Contains(msg, "severity low needs a reason: the CVSS rating is critical") {
			t.Errorf("low with the reason %q: %v", reason, m)
		}
	}
	if m, isErr := set(alice, "critical", "", ""); isErr || !read().is("critical", "critical", "") {
		t.Errorf("the rating: %v, read %+v", m, read())
	}
	if m, isErr := set(alice, "medium", "lab host", ""); isErr {
		t.Fatalf("medium again: %v", m)
	}
	f.ok(alice, "set_field", f001("field", "cvss", "value", vec81))
	if rd := read(); !rd.is("high", "high", "") {
		t.Errorf("a vector of another rating: %+v", rd)
	}
	// without a vector there is no rating to give
	f.ok(alice, "set_field", f001("field", "cvss", "value", ""))
	if rd := read(); !rd.is("high", "", "") {
		t.Errorf("without a vector: %+v", rd)
	}
}

// The severity's base covers the reason: an edit is refused once a colleague
// changed only that. A group's token holds no entry for it: not checked.
func TestMCPOverrideBase(t *testing.T) {
	_, read, set := overrideFx(t)
	if m, isErr := set(alice, "medium", "lab host", read().Bases["severity"]); isErr {
		t.Fatalf("with the base read: %v", m)
	}
	old := read().Bases["severity"]
	if m, isErr := set(dora, "medium", "behind a VPN", ""); isErr {
		t.Fatalf("another reason by dora: %v", m)
	}
	if m, isErr := set(alice, "low", "lab host", old); !isErr || m["code"] != "conflict" || m["message"] != stale || !read().is("medium", "critical", "behind a VPN") {
		t.Fatalf("with the base of before: %v, read %+v", m, read())
	}
	if m, isErr := set(alice, "low", "lab host", read().Bases["severity"]); isErr || !read().is("low", "critical", "lab host") {
		t.Fatalf("with the current base: %v, read %+v", m, read())
	}
	group := read().CVSSBase
	if m, isErr := set(dora, "medium", "behind a VPN", ""); isErr {
		t.Fatalf("by dora again: %v", m)
	}
	if m, isErr := set(alice, "low", "lab host", group); isErr || !read().is("low", "critical", "lab host") {
		t.Fatalf("with cvss_base: %v, read %+v", m, read())
	}
}

// A vector edit writes the severity too, so its answer's base is also the
// severity's: the override is set next without reading the finding again, and
// refused when a colleague changed the severity in between.
func TestMCPSeverityAfterVectorEdit(t *testing.T) {
	f, read, set := overrideFx(t)
	vector := func(v string) string {
		t.Helper()
		nb, _ := object(t, "set_field cvss", f.ok(alice, "set_field", f001("field", "cvss", "value", v)))["base"].(string)
		if nb == "" {
			t.Fatalf("no new base after %q", v)
		}
		return nb
	}
	for _, c := range []struct{ vector, rating string }{{vec98, "critical"}, {vec81, "high"}} {
		if m, isErr := set(alice, "medium", "lab host", vector(c.vector)); isErr || !read().is("medium", c.rating, "lab host") {
			t.Fatalf("after %s: %v, read %+v", c.vector, m, read())
		}
	}
	nb := vector(vec98)
	if m, isErr := set(dora, "low", "behind a VPN", ""); isErr {
		t.Fatalf("by dora: %v", m)
	}
	if m, isErr := set(alice, "medium", "lab host", nb); !isErr || m["code"] != "conflict" || !read().is("low", "critical", "behind a VPN") {
		t.Fatalf("dora's override since: %v, read %+v", m, read())
	}
	// cleared, the override's severity is the manual one
	nb = vector("")
	if m, isErr := set(alice, "medium", "", nb); isErr || !read().is("medium", "", "") {
		t.Fatalf("after the clear: %v, read %+v", m, read())
	}
	if m, isErr := set(alice, "high", "", nb); !isErr || m["code"] != "conflict" || !read().is("medium", "", "") {
		t.Fatalf("the clear's base again: %v, read %+v", m, read())
	}
}

// A reason goes with a severity over a CVSS rating only: with another field,
// or without a vector, it is refused and nothing is written. A blank one is
// none.
func TestMCPReasonRefused(t *testing.T) {
	f := newFx(t)
	text := func() string {
		ref, err := f.s.Store.Finding("acme", "001")
		if err != nil {
			t.Fatal(err)
		}
		return string(ref.F.Bytes())
	}
	before := text()
	for _, c := range []struct{ field, value, message string }{
		{"title", "Another title", "reason goes with the field severity only"},
		{"severity", "low", "a reason needs a CVSS vector"},
	} {
		out, isErr := f.call(alice, "set_field", f001("field", c.field, "value", c.value, "reason", "lab host"))
		if m := object(t, c.field, out); !isErr || m["code"] != "invalid" || m["message"] != c.message {
			t.Errorf("%s with a reason: %s", c.field, out)
		}
		if text() != before {
			t.Errorf("%s with a reason wrote the finding:\n%s", c.field, text())
		}
		f.ok(alice, "set_field", f001("field", c.field, "value", c.value, "reason", " "))
		before = text()
	}
}
