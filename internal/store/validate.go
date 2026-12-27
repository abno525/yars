package store

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/cvss"
)

// The content rules below are those of every write, of the website and of MCP.
// Each returns an ErrInvalidValue error in plain words.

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

// MaxCoAuthors is the most co-authors a finding names, and the most finders.
const MaxCoAuthors = 8

// Check checks the form of the list: at most MaxCoAuthors usernames, none
// twice, and not the author where a name gives the author's rights.
func (l NameList) Check(author string, names []string) error {
	key := l.Key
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
		case l.Rights && n == author:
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

// CheckEngagement accepts an engagement.yaml's values: a one-line name,
// a one-line client, dates as YYYY-MM-DD with the end not before the start,
// ai on or off when it is written, brand the id of a brand (whether there is
// one is for the caller to check), testers a line that prints,
// type pentest or retest (a retest names its source engagement). With prev
// (the engagement as it was), type and source must stay: they are fixed
// when the engagement is created.
func CheckEngagement(prev *Engagement, e Engagement) error {
	if ps := engagementProblems(prev, e); len(ps) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidValue, ps[0])
	}
	return nil
}

// engagementProblems is every problem CheckEngagement finds, in the order of
// the file's fields.
func engagementProblems(prev *Engagement, e Engagement) []string {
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
	if e.Brand != "" && (prev == nil || e.Brand != prev.Brand) && !FileIDRe.MatchString(e.Brand) {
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
	if err := CheckAppendices(c); err != nil {
		return err
	}
	if err := config.CheckCVSSVersion(c.CVSS.Version); err != nil {
		return err
	}
	return c.CVSS.CheckStandard()
}

// CheckAppendices accepts the appendices of a configuration: report sections,
// each once, and not all of them. A report leaves out any other name without a
// word, so yars check asks it of a config.yaml written by hand.
func CheckAppendices(c config.Config) error {
	for i, x := range c.Appendices {
		switch {
		case !slices.Contains(c.ReportSections, x):
			//lint:ignore ST1005 the message starts with the list's name, as those of CheckStructure
			return fmt.Errorf("Appendices: %q is not a report section", x)
		case slices.Contains(c.Appendices[:i], x):
			//lint:ignore ST1005 the message starts with the list's name, as those of CheckStructure
			return fmt.Errorf("Appendices: %q twice", x)
		}
	}
	if len(c.Appendices) > 0 && len(c.Appendices) == len(c.ReportSections) {
		//lint:ignore ST1005 the message starts with the list's name, as those of CheckStructure
		return errors.New("Appendices: at least one report section must not be one")
	}
	return nil
}
