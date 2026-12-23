package store

import (
	"bytes"
	"fmt"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
)

// TemplateCommitKey is the front-matter key with the main repository's
// commit whose version of the template (TemplateKey) a finding took.
const TemplateCommitKey = "template_commit"

// tplBlobsKept is how many versions of templates TemplateAt remembers.
const tplBlobsKept = 128

// parseTemplate is the template slug that the file b holds.
func parseTemplate(slug string, b []byte) (Template, error) {
	f, err := finding.Parse(b)
	if err != nil {
		return Template{}, fmt.Errorf("template %s: %w", slug, err)
	}
	f.Meta.Title = CleanTitle(f.Meta.Title) // as for findings: no bidi controls shown
	return Template{Slug: slug, F: f}, nil
}

// TemplateAt reads template slug as commit left it. ErrNotFound for a name
// or a commit id that is not one, and where the commit has no such file.
func (s *Store) TemplateAt(slug, commit string) (Template, error) {
	if !ValidSlug(slug) || !gitrepo.IsCommitID(commit) {
		return Template{}, ErrNotFound
	}
	key := slug + "\x00" + commit
	b, ok := s.tplBlobs.Get(key)
	if !ok {
		blobs, err := s.repo.Blobs([]string{commit + ":" + templatePath(slug)})
		if err != nil {
			return Template{}, err
		}
		if b = blobs[0]; b == nil {
			return Template{}, ErrNotFound // not remembered: a pull can bring the commit
		}
		s.tplBlobs.Add(key, b) // for good: a commit never changes
	}
	return parseTemplate(slug, b)
}

// templateVersions is one template's list of TemplateHistories, newest
// first.
func (s *Store) templateVersions(slug string) ([]TemplateVersion, error) {
	hs, err := s.TemplateHistories()
	if err != nil {
		return nil, err
	}
	return hs[slug], nil
}

// TemplateSource is the file a finding made from template slug takes, and the
// commit of that version. The two always match. The commit is "" for a text
// that no version has: one not committed yet, one that a merge of two changed
// copies left, or one in the clone of a view, whose commits are its own.
func (s *Store) TemplateSource(slug string) (raw []byte, commit string, err error) {
	t, err := s.Template(slug)
	if err != nil {
		return nil, "", err
	}
	p := templatePath(slug)
	// a second time when a save or a push came between the list and the texts
	for range 2 {
		if _, err := s.freshHead(""); err != nil {
			return nil, "", err
		}
		vs, err := s.templateVersions(slug)
		if err != nil {
			return nil, "", err
		}
		specs := []string{"HEAD:" + p}
		if len(vs) > 0 {
			specs = append(specs, vs[0].Hash+":"+p)
		}
		blobs, err := s.repo.Blobs(specs)
		if err != nil {
			return nil, "", err
		}
		if raw = blobs[0]; raw == nil {
			return t.F.Bytes(), "", nil // written, not committed yet
		}
		if len(vs) > 0 && bytes.Equal(raw, blobs[1]) {
			if s.db == nil && vs[0].Author == System.Name && vs[0].Subject == viewSubject {
				return raw, "", nil
			}
			return raw, vs[0].Hash, nil
		}
	}
	return raw, "", nil
}
