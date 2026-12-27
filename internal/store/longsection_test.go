package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/workflow"
)

// tooLong is what the refusal of a section over finding.MaxBody says.
const tooLong = "invalid section body: a section can have at most 128 KB of text"

// longText is a text over finding.MaxBody, with last as its last line.
func longText(last string) string {
	return strings.Repeat("GET /search?q=1 HTTP/1.1\n", finding.MaxBody/25+1) + "\n" + last
}

// longByHand writes body into section of finding fd, as a file from before
// the limit has it.
func longByHand(t *testing.T, s *Store, dir, fd, section, body string) {
	t.Helper()
	p := filepath.Join(dir, "engagements", eng, "findings", fd, "finding.md")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	f, err := finding.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	f.SetSection(section, body)
	if err := os.WriteFile(p, f.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, filepath.Join(dir, "engagements", eng), "commit", "-qam", "by hand")
	s.Invalidate(eng)
}

// A section over finding.MaxBody is refused in every place that takes one, and
// nothing is written.
func TestLongSectionRefused(t *testing.T) {
	s, dir, fd := ready(t)
	newTemplate(t, s, "hsts", "HSTS")
	src, err := s.CreateFinding(eng, "Second", alice)
	if err != nil {
		t.Fatal(err)
	}
	// each fits, and the two together do not
	half := strings.TrimSuffix(longText(""), "\n")[:finding.MaxBody*3/4]
	for _, d := range []string{fd, src.Dir} {
		if err := s.UpdateSection(eng, d, "Impact", half, "", alice); err != nil {
			t.Fatal(err)
		}
	}
	head, settings := logOf(t, filepath.Join(dir, "engagements", eng), "%H"), logOf(t, dir, "%H")
	long := longText("the end")
	_, made := s.CreateFindingWith(eng, NewFinding{Title: "x", Parts: []Part{SectionEdit{Name: "Impact", Body: long}}}, uAlice)
	for what, err := range map[string]error{
		"a section":        s.UpdateSection(eng, fd, "Impact", long, "", alice),
		"Save all":         s.EditParts(eng, fd, []Part{TitleEdit{Title: "New"}, SectionEdit{Name: "Impact", Body: long}}, uAlice),
		"a report section": s.UpdateReportSection(eng, "Scope", long, "", alice),
		"a template":       s.UpdateTemplateSection("hsts", "Impact", long, "", alice),
	} {
		if !errors.Is(err, ErrInvalidBody) || err.Error() != tooLong {
			t.Errorf("%s: %.200v", what, err)
		}
	}
	for what, err := range map[string]error{"a new finding": made, "a merge": s.Merge(eng, src.Dir, fd, uDora)} {
		if !errors.Is(err, ErrInvalidBody) || !errors.Is(err, finding.ErrTooLong) || !strings.Contains(err.Error(), "Impact: ") {
			t.Errorf("%s: %.200v", what, err)
		}
	}
	if logOf(t, filepath.Join(dir, "engagements", eng), "%H") != head || logOf(t, dir, "%H") != settings {
		t.Error("a refusal made a commit")
	}
	if st := load(t, s, src.Dir).F.Meta.Status; st != "draft" {
		t.Errorf("the source of the refused merge is %s", st)
	}
}

// A section that is longer already stays as it is and holds up nothing else:
// the finding's other sections, its title and rows are saved, it is submitted
// and approved, and its copy for a retest has the whole text. The section
// itself is saved once it fits.
func TestStoredLongSection(t *testing.T) {
	s, dir, fd := ready(t)
	long := longText("the end")
	longByHand(t, s, dir, fd, "Impact", long)
	kept := func(when, eng, fd string) {
		t.Helper()
		ref, err := s.Finding(eng, fd)
		if err != nil {
			t.Fatal(err)
		}
		if got := bodyOf(ref.F, "Impact"); got != long {
			t.Fatalf("%s: the section has %d bytes, want %d", when, len(got), len(long))
		}
	}
	for what, err := range map[string]error{
		"another section": s.UpdateSection(eng, fd, "Description", "Short.", "", alice),
		"the title":       s.UpdateTitle(eng, fd, "New title", uAlice),
		"a row":           s.UpdateDetails(eng, fd, map[string]string{"Location": "/login"}, "", alice),
		"Save all":        s.EditParts(eng, fd, []Part{TitleEdit{Title: "Newer title"}, SectionEdit{Name: "Remediation", Body: "Fix it."}}, uAlice),
	} {
		if err != nil {
			t.Errorf("%s: %.200v", what, err)
		}
	}
	kept("after the edits", eng, fd)
	approve(t, s, eng, fd)
	if st := load(t, s, fd).F.Meta.Status; st != "complete" {
		t.Fatalf("status %s", st)
	}
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{fd}, "", uDora); err != nil {
		t.Fatal(err)
	}
	copies, err := s.ListFindings("rt")
	if err != nil || len(copies) != 1 {
		t.Fatalf("%d copies %v", len(copies), err)
	}
	kept("in the retest", "rt", copies[0].Dir)
	if err := s.Transition(eng, fd, workflow.Reopen, "a longer look", uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateSection(eng, fd, "Impact", long+" of it", "", alice); err == nil || err.Error() != tooLong {
		t.Errorf("the section itself: %.200v", err)
	}
	if err := s.UpdateSection(eng, fd, "Impact", "Short now.", "", alice); err != nil {
		t.Error(err)
	}
}

// A template's section that is too long already is filled in like any other,
// and one that a value would break is refused there too.
func TestStoredLongTemplateSection(t *testing.T) {
	s, dir := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	text := longText("Of:\n\n{{title}}")
	setTplSection(t, s, "hsts", "Impact", "short")
	p := tplFile(dir, "hsts")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	f, err := finding.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	f.SetSection("Impact", text)
	if err := os.WriteFile(p, f.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "commit", "-qam", "by hand")
	ref, err := s.CreateFindingFilled(eng, "No login", "hsts", TemplateFill{}, alice)
	if err != nil {
		t.Fatalf("%.200v", err)
	}
	if got := bodyOf(load(t, s, ref.Dir).F, "Impact"); got != strings.Replace(text, "{{title}}", "No login", 1) {
		t.Errorf("%d bytes, the last ones %q", len(got), got[max(0, len(got)-30):])
	}
	if _, err := s.CreateFindingFilled(eng, "## x", "hsts", TemplateFill{}, alice); !errors.Is(err, ErrInvalidBody) || !strings.Contains(err.Error(), "level-2 headings") {
		t.Errorf("a heading: %.200v", err)
	}
}

// Fix with AI does not ask for a section whose new text could not be saved.
func TestFixNotOnLongSection(t *testing.T) {
	s, dir, fd, ff := fixReady(t, "a foo here", "", func(_ rules.Violation, _, body string) (string, error) {
		return strings.ReplaceAll(body, "foo", "bar"), nil
	})
	longByHand(t, s, dir, fd, "Impact", longText("a foo here"))
	checked(t, s, fd)
	if got := notFixed(t, s, dir, fd); !strings.Contains(got, "at most 128 KB") {
		t.Errorf("reply %q", got)
	}
	if ff.calls != 0 {
		t.Error("the AI was asked")
	}
}
