package policy

import (
	"strings"
	"unicode"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

func isStateFile(ch gitrepo.Change) bool { return ch.Path == store.StateFileName }

// real maps a data-dir path to a path in the pushed repository.
func (c *Checker) real(p string) string {
	if c.Eng == "" {
		return p
	}
	return strings.TrimPrefix(p, "engagements/"+c.Eng+"/")
}

func (c *Checker) show(rev, path string) ([]byte, bool) {
	if rev == "" {
		return nil, false
	}
	b, err := c.Repo.Show(rev, c.real(path))
	return b, err == nil
}

func (c *Checker) listTree(rev, dir string) ([]string, error) {
	return c.Repo.ListTree(rev, c.real(dir))
}

// outside is the problem with a path outside the layout, in the pushed
// repository's own terms.
func (c *Checker) outside() string {
	if c.Eng != "" {
		return "not allowed here; findings must live under findings/<finding>/, the pictures of the report sections in report/attachments/"
	}
	return "not allowed here; this repository holds settings (.yars); findings live in each engagement's repository (/git/e/<id>)"
}

// yarsNames are what the server reads in .yars, as it spells them.
var yarsNames = []string{"config.yaml", "rules", "exporters", "templates", "brands", "languages"}

// yarsExts are the extensions the server reads in each .yars folder.
var yarsExts = map[string][]string{"rules": {".yaml", ".yml"}, "exporters": {".yaml"}, "templates": {".md"}, "brands": {".yaml", ".png"}, "languages": {".yaml"}}

// plainName reports whether a name is ASCII without ~, which every
// case-insensitive file system compares as strings.ToLower does: HFS+
// ignores U+200C and its kin, APFS folds ſ to s, NTFS ı to I, and an NTFS
// 8.3 short name (CONFIG~1.YAM) holds a ~.
func plainName(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r > unicode.MaxASCII || r == '~' })
}

// serverOnly is why p, a path in the main repository, is refused as one of the
// server's own files (config.ServerFiles), "" when it is none.
func serverOnly(p string) string {
	switch config.ServerFile(p) {
	case "":
		return ""
	case ".yars/evidence/":
		return "evidence files stay on the server; upload them on the website"
	case ".yars/views/":
		return "clone views stay on the server"
	case ".yars/work/":
		return "working copies of a backup stay on the server"
	}
	return "accounts, tokens, keys, issued reports and the database stay on the server (yars useradd / yars token), not in git"
}
