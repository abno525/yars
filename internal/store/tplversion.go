package store

import (
	"bytes"
	"cmp"
	"errors"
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
	files, err := s.templateFiles(slug, []string{commit})
	if err != nil {
		return Template{}, err
	}
	if files[0] == nil {
		return Template{}, ErrNotFound
	}
	return parseTemplate(slug, files[0])
}

// templateFiles reads template slug as each of commits, all full commit ids,
// left it (nil: not there), in one git process for those not read before.
func (s *Store) templateFiles(slug string, commits []string) ([][]byte, error) {
	out := make([][]byte, len(commits))
	var specs []string
	var missing []int
	key := func(commit string) string { return slug + "\x00" + commit }
	for i, c := range commits {
		b, ok := s.tplBlobs.Get(key(c))
		if out[i] = b; !ok {
			specs, missing = append(specs, c+":"+templatePath(slug)), append(missing, i)
		}
	}
	if len(specs) == 0 {
		return out, nil
	}
	blobs, err := s.repo.Blobs(specs)
	if err != nil {
		return nil, err
	}
	for n, i := range missing {
		if out[i] = blobs[n]; blobs[n] != nil { // nil is not remembered: a pull can bring the commit
			s.tplBlobs.Add(key(commits[i]), blobs[n]) // for good: a commit never changes
		}
	}
	return out, nil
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

// TemplateLink is the template a finding was made from: the version it took
// and the newest one.
type TemplateLink struct {
	Slug, Title string // Slug "": not made from a template; Title "": no such template now; the slug for one without a title
	Commit      string // the recorded commit ("": none, or not a commit id)
	N           int    // its version number; 0: unknown
	NowCommit   string // the newest version ("": no such template now)
	NowN        int

	Updated        bool   // a later version changed what a finding takes, and it is not dismissed
	SeenN          int    // the version last dismissed (0: none, or not a later version)
	SeenCommit     string // its commit
	SeenBy, SeenAt string // who dismissed it and when
}

// Newer reports whether the template has a version after the recorded one.
func (l TemplateLink) Newer() bool { return l.N > 0 && l.NowN > l.N }

// Key changes when what the finding's head says of the template does.
func (l TemplateLink) Key() string {
	switch {
	case l.Slug == "":
		return ""
	case l.NowCommit == "":
		return "-"
	}
	if l.SeenCommit != "" {
		return l.NowCommit[:8] + "." + l.SeenCommit[:8]
	}
	return l.NowCommit[:8]
}

// TemplateLink reads which template ref was made from, and which version. The
// two keys are what the file has, and a push can write them: a template that
// is no template name reads as none, a commit that is no commit id as not
// recorded. It starts no git process while the main repo's HEAD is unchanged,
// and none at all for a finding without a template.
func (s *Store) TemplateLink(ref FindingRef) (TemplateLink, error) {
	slug, _ := ref.F.Meta.Extra[TemplateKey].(string)
	if !ValidSlug(slug) {
		return TemplateLink{}, nil
	}
	l := TemplateLink{Slug: slug}
	if c, _ := ref.F.Meta.Extra[TemplateCommitKey].(string); gitrepo.IsCommitID(c) {
		l.Commit = c
	}
	t, err := s.Template(slug)
	if errors.Is(err, ErrNotFound) {
		return l, nil
	}
	if err != nil {
		return l, err
	}
	vs, err := s.templateVersions(slug)
	if err != nil {
		return l, err
	}
	l.Title = cmp.Or(t.F.Meta.Title, slug) // a title can be empty once it is cleaned
	if len(vs) > 0 {
		l.NowCommit, l.NowN = vs[0].Hash, vs[0].N
	}
	for _, v := range vs {
		if v.Hash == l.Commit {
			l.N = v.N
		}
	}
	err = s.mark(&l, ref, vs)
	return l, err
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
