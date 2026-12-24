package store

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/render"
	"github.com/abno525/yars/internal/scan"
	"github.com/abno525/yars/internal/workflow"
)

// A scanner's issue can have a template, the same one in every engagement: its
// draft is a finding made from the template then. The link is the template's
// name; one whose template is gone or cannot be read counts as none, as the
// list of templates leaves it out.

// LinkScanTemplate gives what issue id of eng is to its scanner the template
// slug, or with "" none, as u. Findings that are there do not change.
func (s *Store) LinkScanTemplate(eng string, id int64, slug string, u config.User) error {
	if err := s.board(eng); err != nil {
		return err
	}
	if err := s.writable(eng); err != nil {
		return err
	}
	is, err := s.db.ScanIssue(eng, id)
	if err != nil {
		return boardErr(err)
	}
	if slug != "" {
		if _, err := s.Template(slug); err != nil {
			return fmt.Errorf("%w: unknown template", ErrInvalidValue)
		}
	}
	if err := s.db.LinkScanTemplate(eng, id, slug, u.Username); err != nil {
		return boardErr(err)
	}
	// it is done: an error would have the person do it again
	kind := scanKind(ScanImport{Tool: is.Tool})
	if err := s.db.Audit(u.Username, "eng.scan_template", eng, kind+" · "+cmp.Or(slug, "—")); err != nil {
		s.Log().Error("scan: the template is not in the audit log", "eng", eng, "user", u.Username, "err", err)
	}
	return nil
}

// ScanTemplate is the template of is ("" = none) and the severity its draft
// gets: the template's, or the scanner's when that has none.
func (s *Store) ScanTemplate(is ScanIssue) (slug, severity string, err error) {
	slug, err = s.db.ScanTemplate(is.Tool, is.Key)
	if err != nil || slug == "" {
		return "", is.Severity, err
	}
	t, err := s.Template(slug)
	if err != nil {
		return "", is.Severity, nil
	}
	return slug, cmp.Or(cvss.Derive(t.F.Meta.CVSS, t.F.Meta.Severity), is.Severity), nil
}

// scanFromTemplate makes the draft finding of an issue from template slug, as
// New finding does with the issue's title and its first asset, and adds all of
// the assets as and the evidence.
func (s *Store) scanFromTemplate(eng, slug string, is ScanIssue, as []finding.Asset, u config.User) (FindingRef, error) {
	as, err := CleanAssets(as)
	if err != nil {
		return FindingRef{}, err
	}
	raw, commit, err := s.TemplateSource(slug)
	if err != nil {
		return FindingRef{}, err
	}
	e, err := s.Engagement(eng)
	if err != nil {
		return FindingRef{}, err
	}
	a := AuthorOf(u)
	title := scan.Line(CleanTitle(is.Title), 200)
	values := scanValues(title, e, as)
	evidence := scanSections(s.Config().Sections, ScanIssue{Evidence: is.Evidence})
	broken := func(section string, err error) error {
		return &workflow.Denied{Reason: "template " + slug + ": " + section + ": " + err.Error()}
	}
	return s.createFinding(eng, title, a, func(id string) (*finding.Finding, error) {
		f, err := finding.Parse(raw)
		if err != nil {
			return nil, err
		}
		if err := fromTemplate(f, slug, commit, id, title, a.Name, maps.Clone(values), as); err != nil {
			var bad *SectionError
			if errors.As(err, &bad) {
				err = broken(bad.Name, bad.Err)
			}
			return nil, err
		}
		for name, text := range evidence { // after the placeholders: it is not filled
			if had, _ := f.Section(name); strings.TrimSpace(had) != "" {
				text = strings.TrimRight(had, " \t\r\n") + "\n\n" + text
			}
			if err := finding.ValidateBody(text); err != nil {
				return nil, broken(name, err)
			}
			f.SetSection(name, text)
		}
		if f.Meta.Severity == "" {
			if err := f.SetMeta("severity", is.Severity); err != nil {
				return nil, err
			}
		}
		if len(f.Bytes()) > maxScanDraft {
			return nil, errScanAssetText
		}
		return f, nil
	})
}

// scanValues are the values an issue has for a template's placeholders: its
// title, its first asset and the names of e. An asset that is a URL alone gives
// the host too. Title, host and URL are a file's text: one that Markdown would
// not show as it is has no value, so its placeholder stays for a person. A URL
// and a host such as www.acme.test become links to themselves, as typed ones
// do.
func scanValues(title string, e Engagement, as []finding.Asset) map[string]string {
	var first []finding.Asset
	if len(as) > 0 {
		a := as[0]
		if a.Host == "" {
			if at, err := url.Parse(a.URL); err == nil {
				a.Host = at.Hostname()
			}
		}
		first = []finding.Asset{a}
	}
	values := fillValues(title, e, first)
	for _, name := range []string{"title", "host", "url"} {
		v := values[name]
		address := name == "url" || name == "host" && strings.HasPrefix(v, "www.")
		if less := lessRe.ReplaceAllString(v, "$1"); scan.Text(less) != less || !render.Plain(v, address) {
			delete(values, name)
		}
	}
	return values
}

// lessRe is a "<" that opens no tag and no link, as in "2.4 < 2.4.62".
var lessRe = regexp.MustCompile(`<([ =0-9]|$)`)
