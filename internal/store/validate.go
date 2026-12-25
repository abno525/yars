package store

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// The content rules below are shared by the website (the store's writes)
// and git pushes (package policy): what the website can't save, a push
// can't carry. Each returns an ErrInvalidValue error in plain words.

// ValidTitle accepts a title as stored: one line of 1–200 characters with
// no spaces at either end and no hidden text-direction characters (the
// website strips those with CleanTitle before it saves).
func ValidTitle(title string) error {
	if err := CheckTitle(title); err != nil {
		return err
	}
	if CleanTitle(title) != title {
		return fmt.Errorf("%w: the title has spaces at either end or hidden text-direction characters", ErrInvalidValue)
	}
	return nil
}

// CVSSVersionOK reports whether a finding or template whose vector is old may
// get one of version: the team's, or the one its complete vector has now.
func CVSSVersionOK(cfg config.Config, version, old string) bool {
	if version == cfg.CVSS.Version {
		return true
	}
	o, err := cvss.Parse(old)
	return err == nil && o.Version() == version
}

// CheckCVSS accepts a CVSS vector as stored over old, the one there is now
// ("" for none): none, or a complete base vector of a version it may have
// (CVSSVersionOK) in its canonical form (what the website writes).
func CheckCVSS(cfg config.Config, vector, old string) (cvss.Vector, error) {
	if vector == "" {
		return nil, nil
	}
	v, err := cvss.Parse(vector)
	if err != nil {
		return nil, fmt.Errorf("%w: CVSS vector %s: %v", ErrInvalidValue, vector, err)
	}
	if !CVSSVersionOK(cfg, v.Version(), old) {
		return nil, fmt.Errorf("%w: CVSS vector %s: this server scores in CVSS %s", ErrInvalidValue, vector, cfg.CVSS.Version)
	}
	if want := v.String(); vector != want {
		return nil, fmt.Errorf("%w: CVSS vector %s is not written as this server's CVSS %s vector; write %s", ErrInvalidValue, vector, v.Version(), want)
	}
	return v, nil
}

// knownSeverity refuses a severity that is none of the configured ones.
func knownSeverity(cfg config.Config, sev string) error {
	if slices.Contains(cfg.Severities, sev) {
		return nil
	}
	return fmt.Errorf("%w: unknown severity %s (configured: %s)", ErrInvalidValue, sev, strings.Join(cfg.Severities, ", "))
}

// CheckSeverity accepts a severity as stored with its reason and the vector:
// one of the configured severities ("" too, without a vector), and with a
// valid vector either the vector's rating and no reason, or another one and
// the reason for it (Override). Without a vector there is nothing to explain.
func CheckSeverity(cfg config.Config, sev, reason, vector string) error {
	if sev != "" {
		if err := knownSeverity(cfg, sev); err != nil {
			return err
		}
	}
	given := CleanSeverityReason(reason) != ""
	if vector == "" {
		if given {
			return fmt.Errorf("%w: severity_reason needs a CVSS vector; add cvss or remove severity_reason", ErrInvalidValue)
		}
		return nil
	}
	v, err := cvss.Parse(vector)
	if err != nil {
		return nil // CheckCVSS says what is wrong with it
	}
	score, _ := cvss.Score(v)
	r := cvss.Rating(score)
	switch {
	case sev == r && given:
		return fmt.Errorf("%w: severity %s is the CVSS rating; remove severity_reason", ErrInvalidValue, sev)
	case sev == r, sev != "" && given:
		return nil
	}
	shown, or := sev, orReason
	if sev == "" {
		shown, or = "(none)", "" // a reason alone makes no override
	}
	return fmt.Errorf("%w: severity %s does not match the CVSS vector (score %s is %s); set severity: %s%s", ErrInvalidValue, shown, cvss.FormatScore(score), r, r, or)
}

// orReason ends the refusal of a severity that is not the rating, where an
// override is the other way out.
const orReason = ", or add severity_reason"

// CheckAssets accepts an asset list as stored: every row passes
// CleanAssets (rows left empty are harmless).
func CheckAssets(list []finding.Asset) error {
	_, err := CleanAssets(list)
	return err
}

// MaxCoAuthors is the most co-authors a finding names, and the most finders.
const MaxCoAuthors = 8

// CheckCoAuthors checks the form of a co-author list: at most MaxCoAuthors
// usernames, none twice, not the author.
func CheckCoAuthors(author string, names []string) error {
	return checkNames("co_authors", author, names)
}

// CheckFinders is CheckCoAuthors for found_by, which may name the author.
func CheckFinders(names []string) error { return checkNames("found_by", "", names) }

// checkNames checks the list under key; author is who it must not name.
func checkNames(key, author string, names []string) error {
	if len(names) > MaxCoAuthors {
		return fmt.Errorf("%w: %s takes at most %d names", ErrInvalidValue, key, MaxCoAuthors)
	}
	for i, n := range names {
		switch {
		case !ValidID(n):
			if r := []rune(n); len(r) > 40 { // it can be any text
				n = string(r[:40]) + "…"
			}
			return fmt.Errorf("%w: %s: %q is not a username", ErrInvalidValue, key, n)
		case slices.Contains(names[:i], n):
			return fmt.Errorf("%w: %s names %s twice", ErrInvalidValue, key, n)
		case n == author:
			return fmt.Errorf("%w: %s names the author", ErrInvalidValue, key)
		}
	}
	return nil
}

// SameNames reports whether two lists name the same people, in any order.
func SameNames(a, b []string) bool {
	set := func(names []string) []string { return slices.Compact(slices.Sorted(slices.Values(names))) }
	return slices.Equal(set(a), set(b))
}

// SectionProblems checks a finding's (or template's) section bodies, that
// every section has a name (a heading of "##" and spaces has none, and no
// page can show or edit it), and that no section name is used twice: only
// the first one can be shown or edited, yet both would ship in exports.
func SectionProblems(f *finding.Finding) []string {
	var ps []string
	seen := map[string]bool{}
	for _, s := range f.Sections {
		if s.Name == "" {
			ps = append(ps, "a section heading (##) has no name; name it or remove it")
			continue
		}
		if err := finding.ValidateBody(s.Body); err != nil {
			ps = append(ps, "section "+s.Name+": "+err.Error())
		}
		if seen[s.Name] {
			ps = append(ps, "section "+s.Name+" appears twice; merge them into one")
		}
		seen[s.Name] = true
	}
	return ps
}

// preambleProblem is the refusal for text between the front matter and the
// first section heading ("" when there are only blank lines): no page shows
// it and no export carries it. An unclosed code fence there hides every
// heading after it, so the file has no sections at all.
func preambleProblem(f *finding.Finding) string {
	if strings.TrimSpace(f.Preamble) == "" {
		return ""
	}
	p := "text before the first section heading is not shown or exported; move it under a ## heading"
	if err := finding.ValidateBody(f.Preamble); err != nil && len(f.Sections) == 0 {
		p += " (it has an " + err.Error() + ", which hides the headings after it)"
	}
	return p
}

// FindingProblems checks a finding file's content against the rules the
// website saves by: workflow keys, title, co-authors, CVSS, severity, assets,
// references, text before the first heading and sections. With old (the
// previous version of the file), only the parts that changed are checked, so
// an edit of one part is never refused for a problem another part already had.
func FindingProblems(cfg config.Config, f, old *finding.Finding) []string {
	return contentProblems(cfg, f, old, false)
}

// TemplateProblems is FindingProblems for a template, which takes no
// override: its severity is the vector's rating.
func TemplateProblems(cfg config.Config, f, old *finding.Finding) []string {
	return contentProblems(cfg, f, old, true)
}

func contentProblems(cfg config.Config, f, old *finding.Finding, tpl bool) []string {
	var ps []string
	add := func(err error) {
		if err != nil {
			ps = append(ps, strings.TrimPrefix(err.Error(), ErrInvalidValue.Error()+": "))
		}
	}
	if l, ok := f.Legacy(); ok {
		ps = append(ps, "workflow state is managed in YARS, not in the file; remove "+strings.Join(l.Keys, ", ")+" from the front matter")
	}
	n := f.Meta
	var o finding.Meta
	if old != nil {
		o = old.Meta
	}
	if old == nil || n.Title != o.Title {
		add(ValidTitle(n.Title))
	}
	if !SameNames(n.CoAuthors, o.CoAuthors) {
		switch {
		case !tpl:
			add(CheckCoAuthors(n.Author, n.CoAuthors))
		case len(n.CoAuthors) > 0:
			ps = append(ps, "a template takes no co_authors; remove it")
		}
	}
	if !SameNames(n.FoundBy, o.FoundBy) {
		switch {
		case !tpl:
			add(CheckFinders(n.FoundBy))
		case len(n.FoundBy) > 0:
			ps = append(ps, "a template takes no found_by; remove it")
		}
	}
	cvssChanged := old == nil || n.CVSS != o.CVSS
	if cvssChanged {
		_, err := CheckCVSS(cfg, n.CVSS, o.CVSS)
		add(err)
		ps = append(ps, reasonsLeft(n, o)...)
	}
	sevChanged, whyChanged := cvssChanged || n.Severity != o.Severity, n.SeverityReason != o.SeverityReason
	switch {
	case tpl:
		if sevChanged {
			if err := CheckSeverity(cfg, n.Severity, "", n.CVSS); err != nil {
				add(errors.New(strings.TrimSuffix(err.Error(), orReason)))
			}
		}
		if whyChanged && CleanSeverityReason(n.SeverityReason) != "" {
			ps = append(ps, "a template takes no severity_reason; remove it")
		}
	case sevChanged || whyChanged:
		add(CheckSeverity(cfg, n.Severity, n.SeverityReason, n.CVSS))
	}
	if n.RetestResult != "" && n.RetestResult != o.RetestResult {
		switch {
		case tpl:
			ps = append(ps, "a template takes no retest_result; remove it")
		case !slices.Contains(workflow.RetestResults, n.RetestResult):
			ps = append(ps, "retest result must be "+workflow.RetestResultsText())
		}
	}
	if old == nil || !reflect.DeepEqual(n.Assets, o.Assets) {
		rows := n.Assets
		if tpl {
			had := false
			if rows, had = withoutResults(rows); had {
				ps = append(ps, "a template takes no asset results; remove them")
			}
		}
		add(CheckAssets(rows))
	}
	if old == nil || !n.References.Equal(o.References) {
		ps = append(ps, ReferencesProblems(n.References)...)
	}
	// a front matter the website's own edits cannot rewrite (SetMeta)
	if old == nil || f.RawMeta() != old.RawMeta() {
		if p := f.MetaProblem(); p != "" {
			ps = append(ps, p)
		}
	}
	if old == nil || f.Preamble != old.Preamble {
		if p := preambleProblem(f); p != "" {
			ps = append(ps, p)
		}
	}
	for _, p := range SectionProblems(f) {
		if old != nil && !sectionProblemNew(p, old) {
			continue
		}
		ps = append(ps, p)
	}
	return ps
}

// reasonsLeft are the problems of a vector that moved from o's CVSS version
// to another one in n and left reasons of metrics that one does not have: no
// page shows them.
func reasonsLeft(n, o finding.Meta) []string {
	v, err := cvss.Parse(n.CVSS)
	was, wasErr := cvss.Parse(o.CVSS)
	if err != nil || wasErr != nil || v.Version() == was.Version() {
		return nil
	}
	var ps []string
	for _, k := range slices.Sorted(maps.Keys(n.CVSSReasons)) {
		if _, ok := cvss.MetricOf(v.Version(), k); !ok {
			ps = append(ps, "cvss_reasons "+k+": not a CVSS "+v.Version()+" metric; remove it")
		}
	}
	return ps
}

// sectionProblemNew reports whether the old version did not have problem p.
func sectionProblemNew(p string, old *finding.Finding) bool {
	return !slices.Contains(SectionProblems(old), p)
}

// CheckEngagement accepts an engagement.yaml's values: a one-line name,
// a one-line client, dates as YYYY-MM-DD with the end not before the start,
// ai on or off when it is written, brand the id of a brand (whether there is
// one is for the caller to check), testers a line that prints,
// type pentest or retest (a retest names its source engagement). With prev
// (the engagement as it was), type and source must stay: they are fixed
// when the engagement is created.
func CheckEngagement(prev *Engagement, e Engagement) error {
	if ps := EngagementProblems(prev, e); len(ps) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidValue, ps[0])
	}
	return nil
}

// EngagementProblems is every problem CheckEngagement finds (a pushed
// engagement.yaml lists them all), in the order of the file's fields.
func EngagementProblems(prev *Engagement, e Engagement) []string {
	var ps []string
	name, client := strings.TrimSpace(e.Name), strings.TrimSpace(e.Client)
	if name == "" || strings.ContainsAny(name, "\r\n") {
		ps = append(ps, "name is required (one line)")
	}
	if strings.ContainsAny(client, "\r\n") {
		ps = append(ps, "client must be one line")
	}
	if !validDate(e.Start) || !validDate(e.End) {
		ps = append(ps, "dates are YYYY-MM-DD")
	} else if e.Start != "" && e.End != "" && e.End < e.Start {
		ps = append(ps, "the end is before the start")
	}
	// a typo must not read as on: only the two values are taken
	if e.AI != "" && e.AI != "on" && e.AI != "off" {
		ps = append(ps, "ai must be on or off (write ai: off to keep the findings from the AI provider)")
	}
	// a file from before there were brands may hold any value there: it is
	// checked once it is set
	if e.Brand != "" && (prev == nil || e.Brand != prev.Brand) && !brandRe.MatchString(e.Brand) {
		ps = append(ps, "brand must be the id of a brand (lowercase letters, digits, - and _)")
	}
	if (prev == nil || e.Testers != prev.Testers) && !e.Testers.ok() { // as the brand
		ps = append(ps, "testers must be one line of at most 200 characters, without hidden characters (or a list of names)")
	}
	if prev != nil {
		if e.Type != prev.Type {
			ps = append(ps, "type is fixed when the engagement is created; keep type: "+orNone(prev.Type))
		}
		if e.Source != prev.Source {
			ps = append(ps, "source is fixed when the engagement is created; keep source: "+orNone(prev.Source))
		}
		return ps
	}
	switch {
	case e.Type != "pentest" && e.Type != "retest":
		ps = append(ps, "type must be pentest or retest")
	case e.Type == "retest" && !ValidID(e.Source):
		ps = append(ps, "a retest names its source engagement")
	case e.Type == "pentest" && e.Source != "":
		ps = append(ps, "only a retest has a source")
	}
	return ps
}

func orNone(s string) string {
	if s == "" {
		return `""`
	}
	return s
}

// CheckStructure accepts the report structure of a configuration as
// Admin › Structure saves it: every list but the details rows has an
// entry, names are distinct (in any letter case), one line, not starting
// with #, at most 80 characters, severities one lowercase word, report
// sections in distinct files, the appendices some of them but not all, a CVSS
// version this build has, CVSS standard values valid.
func CheckStructure(c config.Config) error {
	files := map[string]string{} // report section file → name
	for _, x := range c.ReportSections {
		f := ReportFile(x)
		if o, ok := files[f]; ok && !strings.EqualFold(o, x) {
			//lint:ignore ST1005 the message starts with the panel's name, as the page shows it
			return fmt.Errorf("Report sections: %q and %q share a file name", o, x)
		}
		files[f] = x
	}
	for _, l := range []struct {
		title string
		v     []string
	}{{"Sections", c.Sections}, {"Details rows", c.DetailsRows}, {"Severities", c.Severities}, {"Report sections", c.ReportSections}} {
		seen := map[string]bool{}
		if len(l.v) == 0 && l.title != "Details rows" {
			return fmt.Errorf("%s: at least one", l.title)
		}
		for _, x := range l.v {
			k := strings.ToLower(x)
			switch {
			case seen[k]:
				return fmt.Errorf("%s: %q twice", l.title, x)
			case strings.TrimSpace(x) != x || x == "":
				return fmt.Errorf("%s: %q has spaces at either end", l.title, x)
			case strings.ContainsAny(x, "\r\n") || strings.HasPrefix(x, "#") || len([]rune(x)) > 80:
				return fmt.Errorf("%s: %q is not a valid name", l.title, x)
			case l.title == "Severities" && (x != strings.ToLower(x) || strings.ContainsAny(x, " /")):
				return fmt.Errorf("%s: %q must be one lowercase word", l.title, x)
			}
			seen[k] = true
		}
	}
	for i, x := range c.Appendices {
		switch {
		case !slices.Contains(c.ReportSections, x):
			//lint:ignore ST1005 the message starts with the list's name, as the others
			return fmt.Errorf("Appendices: %q is not a report section", x)
		case slices.Contains(c.Appendices[:i], x):
			//lint:ignore ST1005 the message starts with the list's name, as the others
			return fmt.Errorf("Appendices: %q twice", x)
		}
	}
	if len(c.Appendices) == len(c.ReportSections) {
		//lint:ignore ST1005 the message starts with the list's name, as the others
		return errors.New("Appendices: at least one report section must not be one")
	}
	if err := config.CheckCVSSVersion(c.CVSS.Version); err != nil {
		return err
	}
	return c.CVSS.CheckStandard()
}

// CheckConfig accepts a .yars/config.yaml as the server loads it and as
// Admin › Structure saves it (config.Parse, then CheckStructure).
func CheckConfig(b []byte) (config.Config, error) {
	c, err := config.Parse(b)
	if err != nil {
		return c, fmt.Errorf("cannot load: %w", err)
	}
	if err := CheckStructure(c); err != nil {
		return c, err
	}
	return c, nil
}

// CheckAttachment accepts a file in a finding's attachments/ folder: a
// plain name directly in the folder, at most MaxAttachment bytes, an image
// or text (as the website accepts uploads), and not executable. An evidence
// pointer is accepted when held says the engagement has its bytes (nil: it
// has none).
func CheckAttachment(name string, data []byte, executable bool, held func(Pointer) bool) error {
	if !attachmentRe.MatchString("attachments/" + name) {
		return fmt.Errorf("%w: attachment names are letters, digits, . _ - directly in attachments/ (no folders)", ErrInvalidValue)
	}
	if executable {
		return fmt.Errorf("%w: attachments cannot be executable (chmod -x)", ErrInvalidValue)
	}
	if err := checkAttachment(data); err != nil {
		return err
	}
	return checkPointer(data, held)
}
