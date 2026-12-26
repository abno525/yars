// Package history reads a finding's past versions from git and compares
// them section by section. Reading starts git (four processes, more when the
// finding was deleted and put back), so the result is cached per repository
// HEAD.
package history

import (
	"reflect"
	"slices"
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
	// Parent is the file before the commit: in its first parent, or what was
	// deleted when the commit puts the finding back (nil: it made the file).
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

// Versions lists every version of the finding at path in r, newest first,
// following renames.
func Versions(r *gitrepo.Repo, path string) ([]Version, error) {
	vs, _, err := read(r, path)
	return vs, err
}

// follow lists the commits of the file p as git follows it, and for each the
// file in it and in its parent. It does not go on with another file that a
// new one resembles, as git does: findings begin with the same headings.
func follow(r *gitrepo.Repo, p string, revs ...string) ([]gitrepo.LogEntry, []gitrepo.Object, error) {
	es, err := r.LogFollow(p, revs...)
	if err != nil || len(es) == 0 {
		return nil, nil, err
	}
	for i := range es {
		if es[i].Path == "" {
			es[i].Path = p
		}
	}
	// the parent has the name of the next older entry (a rename is a commit of
	// its own). Not the next older entry itself: beside a merge that is a
	// commit of the other side
	var specs []string
	for i, e := range es {
		was := es[min(i+1, len(es)-1)].Path
		specs = append(specs, e.Hash+":"+e.Path, e.Hash+"^:"+was, e.Hash+":"+was)
	}
	found, err := r.Objects(specs)
	if err != nil {
		return nil, nil, err
	}
	var objs []gitrepo.Object
	for i := range es {
		own, parent, was := found[3*i], found[3*i+1], found[3*i+2]
		if i+1 < len(es) && es[i+1].Path != es[i].Path && was.ID != "" { // no rename: that file is still there
			more, mobjs, err := besides(r, es[i].Path, es[:i+1], revs)
			return slices.Concat(es[:i+1], more), slices.Concat(objs, []gitrepo.Object{own, {}}, mobjs), err
		}
		objs = append(objs, own, parent)
	}
	return es, objs, nil
}

// besides is follow for the commits of the file p that es, which ends with a
// copy, lacks: from there on git may list those of the other file only. The
// copy can be on a side line, and the finding's own commits on another.
func besides(r *gitrepo.Repo, p string, es []gitrepo.LogEntry, revs []string) ([]gitrepo.LogEntry, []gitrepo.Object, error) {
	all, err := r.LogFile(p, revs...)
	if err != nil {
		return nil, nil, err
	}
	listed := map[string]bool{}
	for _, e := range es {
		listed[e.Hash] = true
	}
	more := slices.DeleteFunc(all, func(e gitrepo.LogEntry) bool { return listed[e.Hash] })
	var specs []string
	for i := range more {
		more[i].Path = p
		specs = append(specs, more[i].Hash+":"+p, more[i].Hash+"^:"+p)
	}
	objs, err := r.Objects(specs)
	return more, objs, err
}

// identity is which finding a file is: its number and its author stay the
// same as long as it lives.
type identity struct{ id, author string }

// number is a finding folder's number as YARS writes it: F-001 of
// F-001-sql-injection.
func number(dir string) string {
	letter, rest, ok := strings.Cut(dir, "-")
	if !ok {
		return dir
	}
	digits, _, _ := strings.Cut(rest, "-")
	return letter + "-" + digits
}

// identities reads them from files, each by its id or as "<rev>:<path>": nil
// for one that is not there or does not parse.
func identities(r *gitrepo.Repo, files ...string) ([]*identity, error) {
	bs, err := r.Blobs(files)
	if err != nil {
		return nil, err
	}
	out := make([]*identity, len(bs))
	for i, b := range bs {
		if f, err := finding.Parse(b); err == nil {
			out[i] = &identity{f.Meta.ID, f.Meta.Author}
		}
	}
	return out, nil
}

// maxDeletions bounds the deletions one history looks behind: somebody can
// make and delete a finding by hand as often as they like.
const maxDeletions = 20

// lineage is follow for a finding. One can be deleted by hand and added again
// in a later commit, under the same folder name or another: that is one
// finding. One can also be made and deleted whose number and folder another
// finding gets later: that is two.
func lineage(r *gitrepo.Repo, p string) ([]gitrepo.LogEntry, []gitrepo.Object, error) {
	es, objs, err := follow(r, p)
	if err != nil || len(es) == 0 {
		return nil, nil, err
	}
	others, err := otherDeletions(r, p, es, objs)
	if err != nil {
		return nil, nil, err
	}
	if len(others) > 0 {
		own, oobjs, err := follow(r, p, append([]string{"HEAD"}, others...)...)
		if err != nil {
			return nil, nil, err
		}
		if len(own) > 0 { // a merge may have made the file: no commit did
			es, objs = own, oobjs
		}
	}
	return beforeDeletion(r, es, objs)
}

// otherDeletions are the commits of es that deleted another finding than the
// one at p now, each as git log leaves it out with all before it ("^<hash>").
func otherDeletions(r *gitrepo.Repo, p string, es []gitrepo.LogEntry, objs []gitrepo.Object) ([]string, error) {
	files, gone := []string{"HEAD:" + p}, []string(nil)
	var size int64
	for i, e := range es {
		was := objs[2*i+1]
		if objs[2*i].ID != "" || was.ID == "" {
			continue
		}
		if size += was.Size; size > MaxLoad || len(gone) == maxDeletions {
			break // newest first: one left out takes the ones before it along
		}
		files, gone = append(files, was.ID), append(gone, "^"+e.Hash)
	}
	if len(gone) == 0 {
		return nil, nil
	}
	who, err := identities(r, files...)
	if err != nil || who[0] == nil {
		return nil, err
	}
	var others []string
	for i, w := range who[1:] {
		if w == nil || *w != *who[0] {
			others = append(others, gone[i])
		}
	}
	return others, nil
}

// beforeDeletion goes on with es before the commit that made the file, when
// that one put a deleted finding back under another folder name.
func beforeDeletion(r *gitrepo.Repo, es []gitrepo.LogEntry, objs []gitrepo.Object) ([]gitrepo.LogEntry, []gitrepo.Object, error) {
	for range maxDeletions {
		last, i := es[len(es)-1], len(objs)-2
		dir := strings.Split(last.Path, "/")
		if objs[i].ID == "" || objs[i+1].ID != "" || len(dir) != 3 {
			return es, objs, nil
		}
		num := dir[0] + "/" + number(dir[1])
		d, err := r.LastDeletion(last.Hash, num+"/"+dir[2], num+"-*/"+dir[2])
		if err != nil || d == nil {
			return es, objs, err
		}
		rev := d.Hash
		if rev == last.Hash {
			rev += "^" // a rename git did not see as one
		}
		old, oobjs, err := follow(r, d.Path, rev)
		if err != nil || len(old) == 0 {
			return es, objs, err
		}
		was := oobjs[0]
		if was.ID == "" {
			was = oobjs[1]
		}
		who, err := identities(r, objs[i].ID, was.ID)
		if err != nil || who[0] == nil || who[1] == nil || *who[0] != *who[1] {
			return es, objs, err
		}
		es, objs = append(es, old...), append(objs, oobjs...)
	}
	return es, objs, nil
}

// read is Versions, and how much the result counts in a Cache.
func read(r *gitrepo.Repo, path string) ([]Version, int64, error) {
	es, objs, err := lineage(r, path)
	if err != nil || len(es) == 0 {
		return nil, 0, err
	}
	for i := 0; i+1 < len(es); i++ {
		if objs[2*i+1].ID == "" { // not in the parent under that name
			if objs[2*i+1] = objs[2*i+2]; objs[2*i+1].ID == "" {
				objs[2*i+1] = objs[2*i+3] // deleted before, and put back here
			}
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
// Changes, and WholeFile the file as one block: when one of the two versions
// can't be read section by section.
const (
	FrontMatter = "Front matter"
	WholeFile   = "finding.md"
)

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

// side is one of two compared versions: its text (with LF, and without the
// byte order mark an editor may write), cut after the front matter, and what
// finding.Parse makes of it (nil: no file there, or it does not parse).
type side struct {
	none             bool
	text, meta, body string
	f                *finding.Finding
}

func split(raw []byte) side {
	if raw == nil {
		return side{none: true}
	}
	s := side{text: strings.ReplaceAll(strings.TrimPrefix(string(raw), "\xef\xbb\xbf"), "\r\n", "\n")}
	f, err := finding.Parse([]byte(s.text))
	if err != nil {
		return s
	}
	s.f, s.body = f, s.text
	if rest, ok := strings.CutPrefix(s.text, "---\n"); ok {
		if i := strings.Index(rest, "\n---\n"); i >= 0 {
			s.meta, s.body = rest[:i+1], rest[i+5:]
		}
	}
	return s
}

// bySection reports whether two versions can be compared section by section.
// Not when one does not parse, or when one has a section the other does not
// show as its own (finding.Unclear): every section behind an open code fence
// would read as removed by who opened it.
func bySection(b, a side) bool {
	if !b.none && b.f == nil || !a.none && a.f == nil {
		return false
	}
	if b.none || a.none || b.body == a.body {
		return true // made or deleted there, or only the front matter differs
	}
	bu, au := b.f.Unclear(), a.f.Unclear()
	unclear := func(s finding.Section) bool { return bu[s.Name] || au[s.Name] }
	return !slices.ContainsFunc(b.f.Sections, unclear) && !slices.ContainsFunc(a.f.Sections, unclear)
}

// bodies are the texts of f's sections by name, the first one of a name as
// finding.Section gives it; none for a file that is not there.
func bodies(f *finding.Finding) (map[string]string, []finding.Section) {
	if f == nil {
		return nil, nil
	}
	by := make(map[string]string, len(f.Sections))
	for _, s := range f.Sections {
		if _, ok := by[s.Name]; !ok {
			by[s.Name] = s.Body
		}
	}
	return by, f.Sections
}

func trim(s string) string { return strings.Trim(s, "\n") }

// Parts names what changed from before to after, as History says it: the
// front matter's parts (the title, severity, CVSS, details, assets,
// classification, retest result), then the sections. Nil when the two can't
// be compared by section (a later commit may repair such a file):
// sections would be named that nobody changed.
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
// version, for one that deletes the file, and for one whose texts were not
// read or can't be compared.
func Changed(vs []Version, i int) []string {
	if i+1 >= len(vs) || vs[i].Unread || vs[i].Raw == nil {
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
	if !reflect.DeepEqual(bm.Details, am.Details) || !reflect.DeepEqual(bm.Extra, am.Extra) || bm.ID != am.ID {
		n = append(n, "details")
	}
	if bm.Author != am.Author {
		n = append(n, "the author")
	}
	if !slices.Equal(bm.CoAuthors, am.CoAuthors) {
		n = append(n, "co-authors")
	}
	if !slices.Equal(bm.FoundBy, am.FoundBy) {
		n = append(n, "found by")
	}
	if !reflect.DeepEqual(bm.Assets, am.Assets) {
		n = append(n, "assets")
	}
	if !bm.References.Equal(am.References) {
		n = append(n, "classification")
	}
	if bm.RetestResult != am.RetestResult {
		n = append(n, "retest result")
	}
	if len(n) == 0 {
		n = []string{"details"} // only formatting changed
	}
	return n
}

// Changes lists what differs from before to after (nil before = the first
// version): the front matter first, then each section in the newer file's
// order, then sections that were removed; the WholeFile when the two can't
// be compared by section.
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
// needs the names only, and a diff of every pair is slow. ok is bySection.
func changed(before, after []byte) (out []SectionChange, ok bool) {
	b, a := split(before), split(after)
	add := func(name, b, a string) {
		if b, a = trim(b), trim(a); b != a {
			out = append(out, SectionChange{Name: name, Before: b, After: a})
		}
	}
	if !bySection(b, a) {
		add(WholeFile, b.text, a.text)
		return out, false
	}
	add(FrontMatter, b.meta, a.meta)
	if b.body == a.body {
		return out, true
	}
	was, gone := bodies(b.f)
	now, here := bodies(a.f)
	for _, x := range here {
		add(x.Name, was[x.Name], x.Body)
	}
	for _, x := range gone {
		if _, ok := now[x.Name]; !ok {
			add(x.Name, x.Body, "")
		}
	}
	return out, true
}

// maxDiff bounds the lines compared one by one; of bigger texts what lies
// between the first and the last change shows as all removed and all added.
const maxDiff = 4000

func tooLong(n, m int) bool { return n*m > maxDiff*maxDiff/4 }

func lines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// Diff compares two texts line by line (longest common subsequence).
func Diff(a, b string) []Line {
	x, y := lines(a), lines(b)
	if !tooLong(len(x), len(y)) {
		return diffLines(x, y)
	}
	// without the lines both start and end with
	top, end := 0, 0
	for top < min(len(x), len(y)) && x[top] == y[top] {
		top++
	}
	for end < min(len(x), len(y))-top && x[len(x)-1-end] == y[len(y)-1-end] {
		end++
	}
	var out []Line
	for i, l := range x[:top] {
		out = append(out, Line{Op: ' ', Old: i + 1, New: i + 1, Text: l})
	}
	for _, l := range diffLines(x[top:len(x)-end], y[top:len(y)-end]) {
		if l.Old > 0 {
			l.Old += top
		}
		if l.New > 0 {
			l.New += top
		}
		out = append(out, l)
	}
	for i := end; i > 0; i-- {
		out = append(out, Line{Op: ' ', Old: len(x) - i + 1, New: len(y) - i + 1, Text: x[len(x)-i]})
	}
	return out
}

// diffLines is Diff for the lines x and y.
func diffLines(x, y []string) []Line {
	n, m := len(x), len(y)
	var out []Line
	if tooLong(n, m) {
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
