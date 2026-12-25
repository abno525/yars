package store

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// The shared content rules, as the website and git pushes use them.
func TestSharedRules(t *testing.T) {
	cfg := config.Default()
	const crit = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	bad := func(what string, err error, want string) {
		t.Helper()
		if !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v (want %q)", what, err, want)
		}
	}
	bad("bidi title", ValidTitle("Upload ‮gnp.exe"), "hidden text-direction")
	bad("empty title", ValidTitle(""), "one line of 1–200")
	if err := ValidTitle("SQL injection"); err != nil {
		t.Error(err)
	}
	_, err := CheckCVSS(cfg, "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "")
	bad("3.0 vector", err, "write "+crit)
	_, err = CheckCVSS(cfg, "CVSS:3.1/C:H/AV:N/AC:L/PR:N/UI:N/S:U/I:H/A:H", "")
	bad("metric order", err, "write "+crit)
	_, err = CheckCVSS(cfg, "CVSS:3.1/AV:N", "")
	bad("partial", err, "missing metric")
	if v, err := CheckCVSS(cfg, crit, ""); err != nil || v == nil {
		t.Errorf("canonical vector: %v", err)
	}
	bad("unknown severity", CheckSeverity(cfg, "banana", "", ""), "unknown severity banana")
	for _, c := range []struct{ name, sev, reason, vector, want string }{
		{"another severity without a reason", "low", "", crit, "severity low does not match the CVSS vector (score 9.8 is critical); set severity: critical, or add severity_reason"},
		{"another severity, a blank reason", "low", " \r\n", crit, "severity low does not match the CVSS vector (score 9.8 is critical); set severity: critical, or add severity_reason"},
		{"no severity", "", "", crit, "severity (none) does not match the CVSS vector (score 9.8 is critical); set severity: critical"},
		{"no severity, a reason", "", "lab host", crit, "severity (none) does not match the CVSS vector (score 9.8 is critical); set severity: critical"},
		{"the rating with a reason", "critical", "lab host", crit, "severity critical is the CVSS rating; remove severity_reason"},
		{"a reason without a vector", "low", "lab host", "", "severity_reason needs a CVSS vector; add cvss or remove severity_reason"},
		{"the rating", "critical", "", crit, ""},
		{"an override", "low", "lab host", crit, ""},
		{"no vector", "low", "", "", ""},
		{"a vector that does not parse", "low", "lab host", "8.1", ""},
	} {
		got := ""
		if err := CheckSeverity(cfg, c.sev, c.reason, c.vector); err != nil {
			got = strings.TrimPrefix(err.Error(), ErrInvalidValue.Error()+": ")
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	bad("port", CheckAssets([]finding.Asset{{Host: "h", Port: "0"}}), "port must be 1–65535")
	pt := Engagement{Name: "A", Type: "pentest"}
	bad("type change", CheckEngagement(&pt, Engagement{Name: "A", Type: "retest", Source: "x"}), "keep type: pentest")
	bad("new retest without source", CheckEngagement(nil, Engagement{Name: "A", Type: "retest"}), "names its source")
	bad("dates", CheckEngagement(&pt, Engagement{Name: "A", Type: "pentest", Start: "2026-02-30"}), "YYYY-MM-DD")
	if ps := EngagementProblems(&pt, Engagement{Name: " ", Type: "retest", Source: "x", Start: "2026-02-30", End: "x"}); len(ps) != 4 {
		t.Errorf("every problem: %q", ps)
	}
	if ps := EngagementProblems(nil, Engagement{Name: "A", Start: "2026-02-03", End: "2026-02-01"}); len(ps) != 2 {
		t.Errorf("new engagement: %q", ps)
	}
	bad("binary", CheckAttachment("a.png", []byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00"), false, nil), "only images, text, PDF, pcap, ZIP and video files can be attached")
	bad("exec", CheckAttachment("a.txt", []byte("x"), true, nil), "executable")
	bad("folder", CheckAttachment("a/b.txt", []byte("x"), false, nil), "no folders")
	if err := CheckAttachment("a.txt", []byte("x"), false, nil); err != nil {
		t.Error(err)
	}
	// evidence itself is never in git, under any name; its pointer is, when
	// the bytes are held
	for _, head := range []string{"%PDF-1.7\n", "PK\x03\x04\x14\x00", "\xd4\xc3\xb2\xa1", "\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom"} {
		bad("evidence", CheckAttachment("a.txt", []byte(head), false, nil), "PDF, pcap, ZIP and video files go up on the website; git keeps a pointer")
	}
	p := Pointer{strings.Repeat("1a2b", 16), 5}
	holds := func(q Pointer) bool { return q == p }
	if err := CheckAttachment("a.pdf", p.Bytes(), false, holds); err != nil {
		t.Errorf("a held pointer: %v", err)
	}
	const unheld = "evidence sha256:1a2b… is not on the server; upload the file on the website"
	bad("a pointer of another size", CheckAttachment("a.pdf", Pointer{p.SHA256, 6}.Bytes(), false, holds), unheld)
	bad("a pointer, nothing held", CheckAttachment("a.pdf", p.Bytes(), false, nil), unheld)
	bad("half a pointer", CheckAttachment("a.pdf", []byte(pointerVersion+"\nsize 5\n"), false, holds), "the evidence pointer does not parse")
}

// A refusal of the pointer alone is a PointerError. The name, the mode and
// the kind of the file are asked first, and theirs is none.
func TestCheckAttachmentPointerError(t *testing.T) {
	p := Pointer{strings.Repeat("1a2b", 16), 5}
	for _, c := range []struct {
		what, name, body string
		exec, pointer    bool
	}{
		{"bytes not held", "a.pdf", string(p.Bytes()), false, true},
		{"half a pointer", "a.pdf", pointerVersion + "\nsize 5\n", false, true},
		{"a pointer in a folder", "a/b.pdf", string(p.Bytes()), false, false},
		{"an executable pointer", "a.pdf", string(p.Bytes()), true, false},
		{"the PDF itself", "a.pdf", "%PDF-1.7\n", false, false},
		{"a program", "a.txt", "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00", false, false},
	} {
		var pe *PointerError
		if err := CheckAttachment(c.name, []byte(c.body), c.exec, nil); err == nil || errors.As(err, &pe) != c.pointer {
			t.Errorf("%s: %v", c.what, err)
		}
	}
}

// A heading of "##" and spaces would make a section with no name, which no
// page can show or edit: the shared check refuses it, for the website and
// pushes alike (backlog, Core).
func TestSectionWithoutNameRefused(t *testing.T) {
	f, err := finding.Parse([]byte("---\nid: F-001\ntitle: X\n---\n\n## Description\n\nText.\n\n##   \n\nOrphan.\n"))
	if err != nil {
		t.Fatal(err)
	}
	ps := FindingProblems(config.Default(), f, nil)
	if len(ps) != 1 || !strings.Contains(ps[0], "a section heading (##) has no name") {
		t.Fatalf("problems %q", ps)
	}
}

// Text before the first section heading is on no page and in no export:
// the shared check refuses it. Blank lines pass, a file that already has
// such text takes an edit of another part, and an unclosed code fence
// there, which hides every heading after it, is named as this problem.
func TestPreambleRefused(t *testing.T) {
	parse := func(body string) *finding.Finding {
		t.Helper()
		f, err := finding.Parse([]byte("---\nid: F-001\ntitle: X\n---\n" + body))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	const want = "text before the first section heading"
	ps := FindingProblems(config.Default(), parse("Hidden note.\n\n## Description\n\nText.\n"), nil)
	if len(ps) != 1 || !strings.Contains(ps[0], want) {
		t.Fatalf("problems %q", ps)
	}
	if ps := FindingProblems(config.Default(), parse("\n\n## Description\n\nText.\n"), nil); len(ps) != 0 {
		t.Fatalf("blank lines refused: %q", ps)
	}
	old := parse("Hidden note.\n\n## Description\n\nText.\n")
	if ps := FindingProblems(config.Default(), parse("Hidden note.\n\n## Description\n\nBetter text.\n"), old); len(ps) != 0 {
		t.Fatalf("edit of another part refused: %q", ps)
	}
	if ps := FindingProblems(config.Default(), parse("Another note.\n\n## Description\n\nText.\n"), old); len(ps) != 1 || !strings.Contains(ps[0], want) {
		t.Fatalf("changed preamble: %q", ps)
	}
	if ps := FindingProblems(config.Default(), parse("\n## Description\n\nText.\n"), old); len(ps) != 0 {
		t.Fatalf("removing it refused: %q", ps)
	}
	ps = FindingProblems(config.Default(), parse("```\nopen\n\n## Description\n\nText.\n\n## Impact\n\nMore.\n"), nil)
	if len(ps) != 1 || !strings.Contains(ps[0], want) || !strings.Contains(ps[0], "unclosed code fence") {
		t.Fatalf("unclosed fence: %q", ps)
	}
}

// A pushed finding may carry an override; its reason is checked with the
// severity and the vector, when one of the three changes.
func TestFindingProblemsOverride(t *testing.T) {
	parse := func(meta, body string) *finding.Finding {
		t.Helper()
		f, err := finding.Parse([]byte("---\nid: F-001\ntitle: X\ncvss: " + vec98 + "\n" + meta + "---\n\n## Description\n\n" + body + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	const over, stale = "severity: low\nseverity_reason: lab host\n", "severity: low\n"
	const mismatch = "severity low does not match the CVSS vector (score 9.8 is critical); set severity: critical, or add severity_reason"
	for _, c := range []struct {
		name   string
		f, old *finding.Finding
		want   string
	}{
		{"a new override", parse(over, "x"), nil, ""},
		{"an override over the rating", parse(over, "x"), parse("severity: critical\n", "x"), ""},
		{"another reason", parse("severity: low\nseverity_reason: test data\n", "x"), parse(over, "x"), ""},
		{"a reason for a severity that had none", parse(over, "x"), parse(stale, "x"), ""},
		{"a section of a file that has the problem already", parse(stale, "y"), parse(stale, "x"), ""},
		{"only the reason removed", parse(stale, "x"), parse(over, "x"), mismatch},
		{"a blank reason", parse("severity: low\nseverity_reason: \" \"\n", "x"), parse(over, "x"), mismatch},
		{"the rating, the reason left", parse("severity: critical\nseverity_reason: lab host\n", "x"), parse(over, "x"), "severity critical is the CVSS rating; remove severity_reason"},
	} {
		var want []string
		if c.want != "" {
			want = []string{c.want}
		}
		if ps := FindingProblems(config.Default(), c.f, c.old); !slices.Equal(ps, want) {
			t.Errorf("%s: %q, want %q", c.name, ps, want)
		}
	}
}

// The form of a co-author list, for the website and a push alike. A list that
// was there before and names the same people is not looked at.
func TestCoAuthorProblems(t *testing.T) {
	parse := func(list string) *finding.Finding {
		t.Helper()
		if list != "" {
			list = "co_authors: " + list + "\n"
		}
		f, err := finding.Parse([]byte("---\nid: F-001\ntitle: X\nauthor: alice\n" + list + "---\n\n## Description\n\nText.\n"))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	long := strings.Repeat("a b", 20)
	for _, c := range []struct {
		name     string
		cur, old string
		new      bool // no older version
		want     string
	}{
		{"none", "", "", true, ""},
		{"two", "[bob, eve]", "", true, ""},
		{"eight", "[a, b, c, d, e, f, g, h]", "", true, ""},
		{"nine, one of them no username", "[a, b, c, d, e, f, g, h, 'i j']", "", true, "co_authors takes at most 8 names"},
		{"no username", "[bob, 'the team']", "", true, `co_authors: "the team" is not a username`},
		{"a long text", "['" + long + "']", "", true, `co_authors: "` + long[:40] + `…" is not a username`},
		{"a mapping", "{a: b}", "", true, `co_authors: "!!map" is not a username`},
		{"twice", "[bob, eve, bob]", "", true, "co_authors names bob twice"},
		{"the author", "[alice]", "", true, "co_authors names the author"},
		{"added to a file", "[alice]", "[bob]", false, "co_authors names the author"},
		{"a bad list that was there", "['the team', alice]", "['the team', alice]", false, ""},
		{"another order", "[alice, 'the team']", "['the team', alice]", false, ""},
		{"taken away", "", "['the team', alice]", false, ""},
	} {
		var old *finding.Finding
		if !c.new {
			old = parse(c.old)
		}
		var want []string
		if c.want != "" {
			want = []string{c.want}
		}
		if ps := FindingProblems(config.Default(), parse(c.cur), old); !slices.Equal(ps, want) {
			t.Errorf("%s: %q, want %q", c.name, ps, want)
		}
	}
	const noKey = "a template takes no co_authors; remove it"
	if ps := TemplateProblems(config.Default(), parse("[bob]"), nil); !slices.Equal(ps, []string{noKey}) {
		t.Errorf("a template: %q", ps)
	}
	if ps := TemplateProblems(config.Default(), parse("[bob]"), parse("[bob]")); len(ps) != 0 {
		t.Errorf("a template that had it: %q", ps)
	}
	if err := CoAuthorList.Check("alice", []string{"alice"}); !errors.Is(err, ErrInvalidValue) {
		t.Errorf("error %v", err)
	}
}

// The website's own writes go through the same rules: a pentest's type
// stays when its settings are saved.
func TestEngagementSettingsKeepType(t *testing.T) {
	s, _ := newStore(t)
	if err := s.CreateEngagement(Engagement{ID: "acme", Name: "ACME"}, alice); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateEngagement(Engagement{ID: "acme", Name: "ACME 2", Type: "retest", Source: "other"}, m17Dir); err != nil {
		t.Fatal(err)
	}
	if e, _ := s.Engagement("acme"); e.Type != "pentest" || e.Source != "" || e.Name != "ACME 2" {
		t.Fatalf("engagement %+v", e)
	}
}

// A finding the server already holds with a broken vector (pushed before
// pushes were checked) can still have another part edited on the website.
func TestWebEditOfGrandfatheredFinding(t *testing.T) {
	s, dir := newStore(t)
	s.CreateEngagement(Engagement{ID: "acme", Name: "ACME"}, alice)
	ref, err := s.CreateFinding("acme", "SQLi", alice)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "engagements", "acme", "findings", ref.Dir, "finding.md")
	f := ref.F
	f.SetMeta("cvss", "CVSS:3.1/AV:N")
	os.WriteFile(p, f.Bytes(), 0o644)
	git(t, filepath.Join(dir, "engagements", "acme"), "commit", "-qam", "old push")
	s.Invalidate("acme")
	if err := s.UpdateSection("acme", ref.Dir, "Impact", "Full read.", "", bob); err != nil {
		t.Fatalf("edit refused: %v", err)
	}
}

// A file pushed in its own layout (no blank lines around a body, spaces
// after a heading) stays as it is when a section is saved with the text it
// already has: no commit, and the sign-offs given for it still count
// (backlog, M10).
func TestUnchangedSaveKeepsPushedFile(t *testing.T) {
	s, dir, fd := ready(t)
	repo := filepath.Join(dir, "engagements", eng)
	p := filepath.Join(repo, "findings", fd, "finding.md")
	b, _ := os.ReadFile(p)
	raw := strings.Replace(string(b), "## Impact\n\n", "## Impact  \n", 1)
	raw = strings.TrimRight(raw, "\n") + "\nDB read.\n"
	os.WriteFile(p, []byte(raw), 0o644)
	git(t, repo, "commit", "-qam", "push in another layout")
	s.Invalidate(eng)
	s.SetReviewers(eng, fd, []string{"bob"}, uAlice)
	if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.Transition(eng, fd, workflow.Clear, "", uBob); err != nil {
		t.Fatal(err)
	}
	ref, _ := s.Finding(eng, fd)
	body, _ := ref.F.Section("Impact")
	head := last(t, dir, "%H")
	if err := s.UpdateSection(eng, fd, "Impact", "\r\n"+strings.TrimSpace(body)+"\r\n", "", uAlice); err != nil {
		t.Fatal(err)
	}
	if last(t, dir, "%H") != head {
		t.Fatal("an unchanged save made a commit")
	}
	if got, _ := os.ReadFile(p); string(got) != raw {
		t.Fatalf("the file was rewritten:\n%s", got)
	}
	if ref, _ := s.Finding(eng, fd); !slices.Contains(ref.F.Meta.ClearedBy, "bob") {
		t.Fatal("bob's sign-off was dropped")
	}
}
