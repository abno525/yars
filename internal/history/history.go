// Package history reads a finding's past versions from git and compares
// them section by section. Reading starts git (three processes), so the
// result is cached per repository HEAD.
package history

import (
	"reflect"
	"strings"
	"time"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/lru"
)

// Version is the file as one commit left it (Raw nil: deleted there, or Unread).
// Token is the API token the commit's Via trailer names (0: none).
type Version struct {
	Hash, Author, Subject string
	Time                  time.Time
	Raw                   []byte
	Token                 int64
	// Parent is the file before the commit: in its first parent (nil: the
	// commit made the file).
	Parent []byte
	// Unread: its text, or the one before it, is past MaxLoad and was not
	// read; what it changed is not known.
	Unread bool
}

// MaxLoad bounds the text read for one finding's history (a var for the
// tests). The first version and the newest ones are read; those between keep
// their place without a text.
var MaxLoad int64 = 32 << 20

// cacheBytes bounds what one Cache keeps; versionCost is what a version
// counts beside its text, its author and its subject.
const (
	cacheBytes  = 64 << 20
	versionCost = 256
)

// AIFor starts the git author name of a commit the AI made for a user (Fix
// with AI, M31): "AI for alice".
const AIFor = "AI for "

// Who is the user a commit author name stands for, and whether the AI made
// the commit for them.
func Who(author string) (user string, ai bool) {
	if u, ok := strings.CutPrefix(author, AIFor); ok && u != "" {
		return u, true
	}
	return author, false
}

// Versions lists every version of path in r, newest first, following
// renames.
func Versions(r *gitrepo.Repo, path string) ([]Version, error) {
	vs, _, err := read(r, path)
	return vs, err
}

// read is Versions, and how much the result counts in a Cache.
func read(r *gitrepo.Repo, path string) ([]Version, int64, error) {
	es, err := r.LogFollow(path)
	if err != nil || len(es) == 0 {
		return nil, 0, err
	}
	at := func(i int) string {
		if p := es[i].Path; p != "" {
			return p
		}
		return path
	}
	// per commit: the file in it, and the file in its parent, which has the
	// name of the next older entry (a rename is a commit of its own). Not the
	// next older entry itself: beside a merge that is a commit of the other side
	specs := make([]string, 0, 2*len(es))
	for i, e := range es {
		specs = append(specs, e.Hash+":"+at(i), e.Hash+"^:"+at(min(i+1, len(es)-1)))
	}
	objs, err := r.Objects(specs)
	if err != nil {
		return nil, 0, err
	}
	for i := 0; i+1 < len(es); i++ {
		if objs[2*i+1].ID == "" { // not in the parent under that name
			objs[2*i+1] = objs[2*i+2]
		}
	}
	texts, size, err := load(r, objs[len(objs)-2], objs)
	if err != nil {
		return nil, 0, err
	}
	unread := func(o gitrepo.Object) bool { return o.ID != "" && texts[o.ID] == nil }
	out := make([]Version, len(es))
	for i, e := range es {
		own, parent := objs[2*i], objs[2*i+1]
		// copies: e's strings are parts of git's whole answer, which would be
		// kept with them, messages of any length included
		out[i] = Version{Hash: strings.Clone(e.Hash), Author: strings.Clone(e.Author), Subject: strings.Clone(e.Subject), Time: e.Time,
			Raw: texts[own.ID], Parent: texts[parent.ID], Token: e.Token, Unread: unread(own) || unread(parent)}
		size += versionCost + int64(len(e.Author)+len(e.Subject))
	}
	return out, size, nil
}

// load reads the texts of objs by their ids, each once: first (the file's
// first version, which a retest's copy shows), then objs in their order, up
// to MaxLoad bytes.
func load(r *gitrepo.Repo, first gitrepo.Object, objs []gitrepo.Object) (map[string][]byte, int64, error) {
	texts := map[string][]byte{"": nil}
	var ids []string
	var size int64
	for _, o := range append([]gitrepo.Object{first}, objs...) {
		if _, ok := texts[o.ID]; ok {
			continue
		}
		if size+o.Size > MaxLoad {
			break
		}
		texts[o.ID] = nil
		ids = append(ids, o.ID)
		size += o.Size
	}
	bs, err := r.Blobs(ids)
	if err != nil {
		return nil, 0, err
	}
	for i, id := range ids {
		texts[id] = bs[i]
	}
	return texts, size, nil
}

// Cache keeps Versions per key while the repository's HEAD stays the same.
type Cache struct{ c *lru.Cache[string, cached] }

type cached struct {
	head string
	vs   []Version
	size int64
}

// NewCache holds up to n files' histories, within cacheBytes.
func NewCache(n int) *Cache { return newCache(n, cacheBytes) }

func newCache(n int, budget int64) *Cache {
	return &Cache{c: lru.NewSized[string, cached](n, budget, func(c cached) int64 { return c.size })}
}

// Versions is Versions(r, path), reused while head is unchanged. key names
// the file (engagement and finding).
func (c *Cache) Versions(r *gitrepo.Repo, key, head, path string) ([]Version, error) {
	if e, ok := c.c.Get(key); ok && e.head == head && head != "" {
		return e.vs, nil
	}
	vs, size, err := read(r, path)
	if err != nil {
		return nil, err
	}
	c.c.Add(key, cached{head: head, vs: vs, size: size})
	return vs, nil
}

// FrontMatter names the front matter (title, severity, CVSS, details) in
// Changes.
const FrontMatter = "Front matter"

// Line is one line of a diff: Op is ' ' (kept), '-' (removed) or '+'
// (added); Old and New are its line numbers on each side (0 = absent).
type Line struct {
	Op       byte
	Old, New int
	Text     string
}

// SectionChange is one part of the file that differs between two versions.
type SectionChange struct {
	Name           string
	Before, After  string
	Added, Removed int
	Lines          []Line
}

// split cuts a finding file into its front matter and sections (by name,
// in file order). A file that doesn't parse counts as one block of text, and
// ok is false.
func split(raw []byte) (meta string, sections []finding.Section, ok bool) {
	if raw == nil {
		return "", nil, true
	}
	// without the byte order mark an editor may write, as finding.Parse reads it
	s := strings.ReplaceAll(strings.TrimPrefix(string(raw), "\xef\xbb\xbf"), "\r\n", "\n")
	f, err := finding.Parse([]byte(s))
	if err != nil {
		return s, nil, false
	}
	if rest, ok := strings.CutPrefix(s, "---\n"); ok {
		if i := strings.Index(rest, "\n---\n"); i >= 0 {
			meta = rest[:i+1]
		}
	}
	return meta, f.Sections, true
}

func trim(s string) string { return strings.Trim(s, "\n") }

// Parts names what changed from before to after, as History says it: the
// front matter's parts (the title, severity, CVSS, details, assets), then
// the sections. Nil when one of the two does not parse (a push may repair
// such a file in a later commit): it has no sections, and every one would be
// named.
func Parts(before, after []byte) []string {
	cs, ok := changed(before, after)
	if !ok {
		return nil
	}
	var n []string
	for _, c := range cs {
		if c.Name == FrontMatter {
			n = append(n, frontMatterParts(before, after)...)
			continue
		}
		n = append(n, c.Name)
	}
	return n
}

// Changed names what version i of vs changed (Parts): nil for the first
// version, and for one whose texts were not read or do not parse.
func Changed(vs []Version, i int) []string {
	if i+1 >= len(vs) || vs[i].Unread {
		return nil
	}
	return Parts(vs[i].Parent, vs[i].Raw)
}

// frontMatterParts lists the front matter parts that differ; anything else
// there (keys YARS does not know) counts as "details".
func frontMatterParts(before, after []byte) []string {
	b, berr := finding.Parse(before)
	a, aerr := finding.Parse(after)
	if berr != nil || aerr != nil {
		return []string{"details"}
	}
	bm, am := b.Meta, a.Meta
	var n []string
	if bm.Title != am.Title {
		n = append(n, "the title")
	}
	if bm.Severity != am.Severity || bm.SeverityReason != am.SeverityReason {
		n = append(n, "severity")
	}
	if bm.CVSS != am.CVSS || !reflect.DeepEqual(bm.CVSSReasons, am.CVSSReasons) {
		n = append(n, "CVSS")
	}
	if !reflect.DeepEqual(bm.Details, am.Details) || !reflect.DeepEqual(bm.Extra, am.Extra) || bm.ID != am.ID || bm.Author != am.Author {
		n = append(n, "details")
	}
	if !reflect.DeepEqual(bm.Assets, am.Assets) {
		n = append(n, "assets")
	}
	if len(n) == 0 {
		n = []string{"details"} // only formatting changed
	}
	return n
}

// Changes lists what differs from before to after (nil before = the first
// version): the front matter first, then each section in the newer file's
// order, then sections that were removed.
func Changes(before, after []byte) []SectionChange {
	cs, _ := changed(before, after)
	for i := range cs {
		c := &cs[i]
		c.Lines = Diff(c.Before, c.After)
		for _, l := range c.Lines {
			switch l.Op {
			case '+':
				c.Added++
			case '-':
				c.Removed++
			}
		}
	}
	return cs
}

// changed is Changes without the lines and their counts: a list of versions
// needs the names only, and a diff of every pair is slow. ok: both parse.
func changed(before, after []byte) (out []SectionChange, ok bool) {
	bm, bs, bok := split(before)
	am, as, aok := split(after)
	add := func(name, b, a string) {
		if b, a = trim(b), trim(a); b != a {
			out = append(out, SectionChange{Name: name, Before: b, After: a})
		}
	}
	add(FrontMatter, bm, am)
	body := func(ss []finding.Section, name string) (string, bool) {
		for _, x := range ss {
			if x.Name == name {
				return x.Body, true
			}
		}
		return "", false
	}
	for _, x := range as {
		old, _ := body(bs, x.Name)
		add(x.Name, old, x.Body)
	}
	for _, x := range bs {
		if _, ok := body(as, x.Name); !ok {
			add(x.Name, x.Body, "")
		}
	}
	return out, bok && aok
}

// maxDiff bounds the lines compared one by one; bigger texts show as all
// removed and all added.
const maxDiff = 4000

func lines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// Diff compares two texts line by line (longest common subsequence).
func Diff(a, b string) []Line {
	x, y := lines(a), lines(b)
	n, m := len(x), len(y)
	var out []Line
	if n*m > maxDiff*maxDiff/4 {
		for i, l := range x {
			out = append(out, Line{Op: '-', Old: i + 1, Text: l})
		}
		for j, l := range y {
			out = append(out, Line{Op: '+', New: j + 1, Text: l})
		}
		return out
	}
	// lcs[i][j]: common length of x[i:] and y[j:]
	lcs := make([][]int32, n+1)
	for i := range lcs {
		lcs[i] = make([]int32, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && x[i] == y[j]:
			out = append(out, Line{Op: ' ', Old: i + 1, New: j + 1, Text: x[i]})
			i++
			j++
		case j < m && (i == n || lcs[i][j+1] > lcs[i+1][j]):
			out = append(out, Line{Op: '+', New: j + 1, Text: y[j]})
			j++
		default:
			out = append(out, Line{Op: '-', Old: i + 1, Text: x[i]})
			i++
		}
	}
	return out
}
