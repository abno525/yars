package store

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
)

// TemplatesDir holds finding templates in the main repo: one finding file
// (front matter and sections) per template, named <slug>.md.
const TemplatesDir = ".yars/templates"

// TemplateKey is the front-matter key naming the template a finding was
// created from (usage counts come from it).
const TemplateKey = "template"

// Template is one finding template.
type Template struct {
	Slug string
	F    *finding.Finding
}

// ValidSlug accepts template names: path-safe, no extension.
func ValidSlug(slug string) bool { return ValidID(slug) && !strings.Contains(slug, ".") }

func templatePath(slug string) string { return path.Join(TemplatesDir, slug+".md") }

// NewTemplate is an empty template with the configured sections.
func (s *Store) NewTemplate(title string) *finding.Finding {
	f := finding.New("", strings.TrimSpace(title), "", s.Config().Sections)
	f.Meta.Status = ""
	return f
}

// Templates lists the templates, sorted by title. Unreadable files are
// skipped.
func (s *Store) Templates() ([]Template, error) {
	ents, err := s.readDir(TemplatesDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Template
	for _, e := range ents {
		slug, ok := strings.CutSuffix(e.Name(), ".md")
		if !ok || e.IsDir() || !ValidSlug(slug) {
			continue
		}
		if t, err := s.Template(slug); err == nil {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := strings.ToLower(out[i].F.Meta.Title), strings.ToLower(out[j].F.Meta.Title)
		if a != b {
			return a < b
		}
		return out[i].Slug < out[j].Slug
	})
	return out, nil
}

// Template reads one template.
func (s *Store) Template(slug string) (Template, error) {
	if !ValidSlug(slug) {
		return Template{}, ErrNotFound
	}
	b, err := s.readFile(templatePath(slug))
	if errors.Is(err, fs.ErrNotExist) {
		return Template{}, ErrNotFound
	}
	if err != nil {
		return Template{}, err
	}
	return parseTemplate(slug, b)
}

// SaveTemplate changes (or creates) template slug with one settings commit
// as a. edit gets the current template (nil when there is none) and
// returns the new one; its errors are returned unchanged.
func (s *Store) SaveTemplate(slug string, a Actor, edit func(cur *finding.Finding) (*finding.Finding, error)) error {
	if !ValidSlug(slug) {
		return fmt.Errorf("%w: template name %q", ErrInvalidValue, slug)
	}
	p := templatePath(slug)
	return s.EditSettings("templates: save "+slug, a, func(read func(string) ([]byte, error)) ([]SettingsFile, error) {
		var cur *finding.Finding
		b, err := read(p)
		switch {
		case err == nil:
			if cur, err = finding.Parse(b); err != nil {
				return nil, fmt.Errorf("template %s: %w", slug, err)
			}
		case !errors.Is(err, fs.ErrNotExist):
			return nil, err
		}
		next, err := edit(cur)
		if err != nil || next == nil {
			return nil, err
		}
		nb := next.Bytes()
		if b != nil && string(nb) == string(b) {
			return nil, nil
		}
		return []SettingsFile{{Path: p, Data: nb}}, nil
	}, nil)
}

// errTemplateTaken: there is a template file of that name.
var errTemplateTaken = errors.New("the template name is taken")

// CreateTemplate adds f, called title, as a new template with one settings
// commit as a and returns its name: the slug of the title, with a number behind
// it while another template has that name. Each name is looked up under the
// lock of the write, so two templates of one title made at once are two. The
// title follows the rule of a finding's (CheckTitle).
func (s *Store) CreateTemplate(title string, f *finding.Finding, a Actor) (string, error) {
	title = CleanTitle(title)
	if err := CheckTitle(title); err != nil {
		return "", err
	}
	if err := f.SetMeta("title", title); err != nil {
		return "", err
	}
	base := Slug(title)
	slug := base
	for i := 2; ; i++ {
		if slug != "new" { // the address that makes one
			if err := s.addTemplate(slug, f, a); !errors.Is(err, errTemplateTaken) {
				return slug, err
			}
		}
		slug = fmt.Sprintf("%s-%d", base, i)
	}
}

// addTemplate writes f as template slug, or answers errTemplateTaken. A file
// that does not read as a template has its name too.
func (s *Store) addTemplate(slug string, f *finding.Finding, a Actor) error {
	p := templatePath(slug)
	return s.EditSettings("templates: save "+slug, a, func(read func(string) ([]byte, error)) ([]SettingsFile, error) {
		if _, err := read(p); err == nil {
			return nil, errTemplateTaken
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		return []SettingsFile{{Path: p, Data: f.Bytes()}}, nil
	}, nil)
}

// UpdateTemplateHead changes the title and the severity of template slug (nil:
// it stays) with one commit as a. A new title follows the rule of a finding's
// (CheckTitle); one from before the rule stays as it is. With a vector the
// severity is its rating.
func (s *Store) UpdateTemplateHead(slug string, title, severity *string, a Actor) error {
	return s.SaveTemplate(slug, a, func(cur *finding.Finding) (*finding.Finding, error) {
		if cur == nil {
			return nil, ErrNotFound
		}
		if title != nil {
			if t := CleanTitle(*title); t != CleanTitle(cur.Meta.Title) {
				if err := CheckTitle(t); err != nil {
					return nil, err
				}
				if err := cur.SetMeta("title", t); err != nil {
					return nil, err
				}
			}
		}
		sev := cur.Meta.Severity
		if severity != nil {
			sev = *severity
		}
		return cur, cur.SetMeta("severity", cvss.Derive(cur.Meta.CVSS, sev))
	})
}

// UpdateTemplateSection replaces one section of a template as UpdateSection
// does a finding's; a non-empty base must be BodyHash of the section's current
// body (else ErrConflict).
func (s *Store) UpdateTemplateSection(slug, section, body, base string, a Actor) error {
	e := SectionEdit{Name: section, Body: body, Base: base}
	if err := e.check(s); err != nil {
		return err
	}
	return s.SaveTemplate(slug, a, func(cur *finding.Finding) (*finding.Finding, error) {
		if cur == nil {
			return nil, ErrNotFound
		}
		_, err := e.apply(s, cur)
		return cur, err
	})
}

// UpdateTemplateDetails replaces the given details rows of template slug,
// as for a finding: table is the whole table's base (UpdateDetailsBase), else
// each row is checked against its base in bases (UpdateDetailsRows). One
// commit as a.
func (s *Store) UpdateTemplateDetails(slug string, values, bases map[string]string, table string, a Actor) error {
	return s.SaveTemplate(slug, a, func(cur *finding.Finding) (*finding.Finding, error) {
		if cur == nil {
			return nil, ErrNotFound
		}
		if err := detailsStale(cur.Meta, values, bases, table); err != nil {
			return nil, err
		}
		_, err := s.writeDetails(cur, values)
		return cur, err
	})
}

// UpdateTemplateCVSS applies ch to template slug as UpdateCVSSRows does to
// a finding, with one commit as a, and returns the new bases of every CVSS
// row. A template holds no override: its vector sets the severity.
func (s *Store) UpdateTemplateCVSS(slug string, ch CVSSChange, a Actor) (map[string]string, error) {
	ch.Severity, ch.SeverityReason = nil, ""
	v, err := s.changeVector(ch)
	if err != nil {
		return nil, err
	}
	var out map[string]string
	err = s.SaveTemplate(slug, a, func(cur *finding.Finding) (*finding.Finding, error) {
		if cur == nil {
			return nil, ErrNotFound
		}
		// a file written by hand may carry the key
		if err := cur.SetMeta("severity_reason", nil); err != nil {
			return nil, err
		}
		_, bases, err := applyCVSS(s.Config(), cur, ch, v)
		out = bases
		return cur, err
	})
	return out, err
}

// TemplateVersion is one commit of a template file: N counts from 1 (the
// save that made it).
type TemplateVersion struct {
	N                     int
	Hash, Author, Subject string
	Time                  time.Time
}

// tplHistCache is the templates' versions, valid while the main HEAD is at.
// mu is held across the one git log that fills it.
type tplHistCache struct {
	mu sync.Mutex
	m  map[string][]TemplateVersion
	at string
}

// get returns the versions at head, from load when they are not kept. An empty
// head is never served from the cache.
func (c *tplHistCache) get(head string, load func() (map[string][]TemplateVersion, error)) (map[string][]TemplateVersion, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m != nil && head != "" && c.at == head {
		return c.m, nil
	}
	m, err := load()
	if err != nil {
		return nil, err
	}
	c.m, c.at = m, head
	return m, nil
}

// TemplateHistories returns every template's versions from git, newest
// first, by slug. A template deleted and made again starts at 1. It runs one
// git process, and none while the main repo's HEAD is unchanged.
func (s *Store) TemplateHistories() (map[string][]TemplateVersion, error) {
	read := s.head
	if s.db == nil {
		read = s.freshHead // a clone's HEAD moves outside this process
	}
	head, err := read("")
	if err != nil {
		return nil, err
	}
	return s.tplHist.get(head, s.templateHistories)
}

// templateHistories reads the versions from git.
func (s *Store) templateHistories() (map[string][]TemplateVersion, error) {
	es, err := s.repo.LogDir(TemplatesDir)
	if err != nil {
		return nil, err
	}
	out := map[string][]TemplateVersion{}
	ended := map[string]bool{} // deleted at a newer commit: older ones don't count
	for _, e := range es {
		for _, p := range e.Paths {
			slug, ok := strings.CutSuffix(strings.TrimPrefix(p, TemplatesDir+"/"), ".md")
			if !ok || !ValidSlug(slug) || ended[slug] {
				continue
			}
			if e.Subject == "templates: delete "+slug {
				ended[slug] = true
				continue
			}
			out[slug] = append(out[slug], TemplateVersion{Hash: e.Hash, Author: e.Author, Subject: e.Subject, Time: e.Time})
		}
	}
	for _, vs := range out {
		for i := range vs {
			vs[i].N = len(vs) - i
		}
	}
	return out, nil
}

// DeleteTemplate removes a template with one settings commit.
func (s *Store) DeleteTemplate(slug string, a Actor) error {
	if !ValidSlug(slug) {
		return ErrNotFound
	}
	p := templatePath(slug)
	return s.EditSettings("templates: delete "+slug, a, func(read func(string) ([]byte, error)) ([]SettingsFile, error) {
		if _, err := read(p); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, ErrNotFound
			}
			return nil, err
		}
		return []SettingsFile{{Path: p}}, nil
	}, nil)
}

// FromTemplate is a new draft finding made from the template file raw, named
// slug: its sections, severity, CVSS, details and references, with the new
// id, title and author, and in the front matter the template's name and the
// commit of its version ("": left out). An assets list that a template written
// by hand carries is left out: the affected assets are each finding's own. So
// is a severity's reason: a template takes no override, and its severity is
// the vector's rating, as its page shows it. And a retest result: a new
// finding is no copy. And co-authors and finders: they are each finding's own.
//
// The template's placeholders get the title, the names of e and what fill
// has; the finding keeps those values (TemplateFieldsKey). What fill has is
// its first affected asset too.
func FromTemplate(raw []byte, slug, commit, id, title, author string, e Engagement, fill TemplateFill) (*finding.Finding, error) {
	f, err := finding.Parse(raw)
	if err != nil {
		return nil, err
	}
	typed, err := fill.assets()
	if err != nil {
		return nil, err
	}
	asks, values := asksFor(f), fillValues(title, e, typed)
	maps.DeleteFunc(values, func(name, _ string) bool { return !slices.Contains(asks, name) })
	if err := fillTemplate(f, values); err != nil {
		return nil, err
	}
	var version, fields, assets any // nil: a key the template carries itself goes too
	if commit != "" {
		version = commit
	}
	if len(values) > 0 {
		fields = finding.OrderedMap(finding.Placeholders, values)
	}
	if len(typed) > 0 {
		assets = typed
	}
	for _, kv := range []struct {
		k string
		v any
	}{{"id", id}, {"title", strings.TrimSpace(title)}, {"author", author}, {"co_authors", nil}, {"found_by", nil}, {TemplateKey, slug}, {TemplateCommitKey, version}, {TemplateFieldsKey, fields}, {"assets", assets}, {"severity_reason", nil}, {"retest_result", nil}} {
		if err := f.SetMeta(kv.k, kv.v); err != nil {
			return nil, err
		}
	}
	if sev := cvss.Derive(f.Meta.CVSS, f.Meta.Severity); sev != f.Meta.Severity {
		if err := f.SetMeta("severity", sev); err != nil {
			return nil, err
		}
	}
	f.Meta.Status = "draft"
	return f, nil
}

// CreateFindingFrom is CreateFindingFilled with nothing typed.
func (s *Store) CreateFindingFrom(engID, title, slug string, a gitrepo.Author) (FindingRef, error) {
	return s.CreateFindingFilled(engID, title, slug, TemplateFill{}, a)
}

// CreateFindingFilled adds a finding made from template slug (FromTemplate),
// its placeholders filled. It records the version it took (TemplateSource). A
// value that breaks a section is a *SectionError.
func (s *Store) CreateFindingFilled(engID, title, slug string, fill TemplateFill, a gitrepo.Author) (FindingRef, error) {
	return s.makeFinding(engID, NewFinding{Title: title, Template: slug, Fill: fill}, a)
}

// CreateFindingFound is CreateFindingFilled, or with slug "" CreateFinding, of
// a finding that somebody else found (NewFinding.Finders).
func (s *Store) CreateFindingFound(engID, title, slug string, fill TemplateFill, finders []string, who Actor) (FindingRef, error) {
	return s.makeFinding(engID, NewFinding{Title: title, Template: slug, Fill: fill, Finders: finders}, who)
}
