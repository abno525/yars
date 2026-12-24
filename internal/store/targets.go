package store

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
)

// ScopeTarget is one row of a scope list: any line that names a target, and a
// note.
type ScopeTarget struct {
	Target string `yaml:"target" json:"target"`
	Note   string `yaml:"note,omitempty" json:"note"`
}

// Scope is an engagement's report/scope.yaml: what was tested, and what was
// not to be.
type Scope struct {
	Targets    []ScopeTarget `yaml:"targets" json:"targets"`
	OutOfScope []ScopeTarget `yaml:"out_of_scope" json:"out_of_scope"`
}

// The lists' names in UpdateTargets and in the website's addresses.
const (
	TargetsIn  = "in"
	TargetsOut = "out"
)

// List is the list of that name, nil for another name.
func (s Scope) List(list string) []ScopeTarget {
	switch list {
	case TargetsIn:
		return s.Targets
	case TargetsOut:
		return s.OutOfScope
	}
	return nil
}

// ForJSON is s for an answer in JSON: an empty list is [] there, never null.
func (s Scope) ForJSON() Scope {
	return Scope{Targets: append([]ScopeTarget{}, s.Targets...), OutOfScope: append([]ScopeTarget{}, s.OutOfScope...)}
}

// MaxTargets is the most rows one scope list has.
const MaxTargets = 500

// maxTargetText is the longest target or note, in characters.
const maxTargetText = 500

// maxTargetList is the most text one list has, in bytes. Escaped, a form is at
// most three times that, so the website's editor can send every saved list
// back.
const maxTargetList = 512 << 10

// maxScopeFile is the largest report/scope.yaml that is read at all: more than
// two lists at their limit take with every character escaped.
const maxScopeFile = 4 << 20

// ErrScopeFile: report/scope.yaml does not load. It is the same words each
// time, never the YAML reader's own: they quote the file.
var ErrScopeFile = fmt.Errorf("%w: report/scope.yaml does not load; change it with git", ErrInvalidValue)

// errScopeUnspliced refuses a change of a report/scope.yaml that
// finding.SpliceKey cannot rewrite.
var errScopeUnspliced = fmt.Errorf("%w: report/scope.yaml has a comment at the first column inside the list, or is not written one key per line, each at the first column; change it with git", ErrInvalidValue)

// scopePath is where the scope lists live in the engagement repo. No report
// section can take the name: theirs end in .md.
func scopePath(eng string) string { return path.Join(engDir(eng), "report", "scope.yaml") }

// ParseScope reads report/scope.yaml as a report and the website show it:
// trimmed, without empty rows and hidden characters. A key it does not know is
// passed over (a push cannot bring one).
func ParseScope(b []byte) (Scope, error) {
	var sc Scope
	if len(b) > maxScopeFile || yaml.Unmarshal(b, &sc) != nil {
		return Scope{}, ErrScopeFile
	}
	for _, list := range []*[]ScopeTarget{&sc.Targets, &sc.OutOfScope} {
		var rows []ScopeTarget
		for _, r := range *list {
			if r = r.clean(); r != (ScopeTarget{}) {
				rows = append(rows, r)
			}
		}
		*list = rows
	}
	return sc, nil
}

func (r ScopeTarget) clean() ScopeTarget {
	return ScopeTarget{Target: CleanTitle(r.Target), Note: CleanTitle(r.Note)}
}

// problem is what is wrong with a cleaned row, "" for nothing.
func (r ScopeTarget) problem() string {
	if !fitsLine(r.Target, maxTargetText) || !fitsLine(r.Note, maxTargetText) {
		return fmt.Sprintf("one line, at most %d characters", maxTargetText)
	}
	if r.Target == "" {
		return "a target is required"
	}
	return ""
}

// fitsLine reports whether v is one line of at most most characters, without
// control characters but a tab.
func fitsLine(v string, most int) bool {
	breaks := strings.ContainsFunc(v, func(c rune) bool {
		return unicode.IsControl(c) && c != '\t' || c == '\u2028' || c == '\u2029'
	})
	return !breaks && utf8.RuneCountInString(v) <= most
}

// cleanTargets is rows as they are stored, without the empty ones, and all
// that is wrong with them: with a row, or (whole) with the list.
func cleanTargets(rows []ScopeTarget) (out []ScopeTarget, bad []string, whole string) {
	size := 0
	for i, r := range rows {
		if r = r.clean(); r == (ScopeTarget{}) {
			continue
		}
		if p := r.problem(); p != "" {
			bad = append(bad, fmt.Sprintf("row %d: %s", i+1, p))
		}
		size += len(r.Target) + len(r.Note)
		out = append(out, r)
	}
	switch {
	case len(out) > MaxTargets:
		whole = fmt.Sprintf("at most %d rows", MaxTargets)
	case size > maxTargetList:
		whole = "the list is too large"
	}
	return out, bad, whole
}

// CleanTargets trims the rows, takes hidden characters out, drops empty rows
// and checks the rest: a target is required, and no field spans lines.
func CleanTargets(rows []ScopeTarget) ([]ScopeTarget, error) {
	out, bad, whole := cleanTargets(rows)
	if whole != "" {
		bad = append(bad, whole)
	}
	if len(bad) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrInvalidValue, bad[0])
	}
	return out, nil
}

// TargetsHash identifies one scope list for optimistic concurrency. An empty
// list has one too.
func TargetsHash(rows []ScopeTarget) string {
	var b strings.Builder
	for _, r := range rows {
		b.WriteString(r.Target + "\x00" + r.Note + "\x01")
	}
	return BodyHash(b.String())
}

// oneDocument reads b, a pushed file of one YAML document, for the checks of
// what it says. never is what no commit may hold, whatever the file is for:
// more than most bytes, no UTF-8, no YAML, a key that is not in top and, below
// the top, not in row, and a second document, whose keys nobody checks. doc is
// nil when there is nothing more to check.
func oneDocument(b []byte, most int, top, row []string) (doc *yaml.Node, never []string) {
	switch {
	case len(b) > most:
		return nil, []string{fmt.Sprintf("the file is too large (at most %d MB)", most>>20)}
	case !utf8.Valid(b): // YAML in UTF-16 too
		return nil, []string{"the file is not UTF-8 text"}
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	doc = new(yaml.Node)
	if err := dec.Decode(doc); errors.Is(err, io.EOF) {
		return nil, nil
	} else if err != nil {
		return nil, []string{"not valid YAML: " + errLine(err)}
	}
	never = foreignKeys(doc, top, row)
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		never = append(never, "only one document is allowed (remove what follows ---)")
	}
	return doc, never
}

// errLine is err's message on one line.
func errLine(err error) string { return strings.Join(strings.Fields(err.Error()), " ") }

// ScopeProblems is what is wrong with a pushed report/scope.yaml. never is
// what no commit may hold, since git keeps it: a key the file does not know (it
// may be a password), a second document, a file that is too large, and one that
// is no YAML: its keys cannot be told. rest is what a later commit of the push
// can put right.
func ScopeProblems(b []byte) (never, rest []string) {
	doc, never := oneDocument(b, maxScopeFile, []string{"targets", "out_of_scope"}, []string{"target", "note"})
	if doc == nil {
		return never, nil
	}
	var sc Scope
	if err := doc.Decode(&sc); err != nil {
		return never, []string{"cannot parse: " + errLine(err)}
	}
	for _, l := range []struct {
		key  string
		rows []ScopeTarget
	}{{"targets", sc.Targets}, {"out_of_scope", sc.OutOfScope}} {
		_, bad, whole := cleanTargets(l.rows)
		for _, p := range bad {
			rest = append(rest, l.key+" "+p)
		}
		if whole != "" {
			rest = append(rest, l.key+": "+whole)
		}
	}
	return never, rest
}

func foreignKey(key string, line int) string {
	return fmt.Sprintf("unknown key %.60q (line %d)", key, line)
}

// foreignKeys are the keys in n, however deep, that the file does not have:
// top are those of its top, row those of all below it.
func foreignKeys(n *yaml.Node, top, row []string) []string {
	var out []string
	for i, c := range n.Content {
		if n.Kind == yaml.MappingNode && i%2 == 0 && (c.Kind != yaml.ScalarNode || !slices.Contains(top, c.Value)) {
			out = append(out, foreignKey(c.Value, c.Line))
		}
		if n.Kind == yaml.DocumentNode {
			out = append(out, foreignKeys(c, top, row)...)
		} else {
			out = append(out, foreignKeys(c, row, row)...)
		}
	}
	return out
}

// Scope reads an engagement's scope lists; without a file they are empty.
func (s *Store) Scope(eng string) (Scope, error) {
	if _, err := s.Engagement(eng); err != nil {
		return Scope{}, err
	}
	b, err := s.readFile(scopePath(eng))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Scope{}, err
	}
	return ParseScope(b)
}

// UpdateTargets replaces one scope list (TargetsIn, TargetsOut) of eng, with
// one commit as u, who is on its team or sees every engagement. A non-empty
// base must be TargetsHash of that list, else ErrConflict: the other list may
// have changed. Only the list's lines are rewritten (finding.SpliceKey); an
// empty one takes its key away. Rows that are there already are no commit, and
// a file that does not load is not written over.
func (s *Store) UpdateTargets(eng, list string, rows []ScopeTarget, base string, u config.User) error {
	key, msg := "targets", "report: edit targets"
	switch list {
	case TargetsIn:
	case TargetsOut:
		key, msg = "out_of_scope", "report: edit out of scope"
	default:
		return ErrNotFound
	}
	rows, err := CleanTargets(rows)
	if err != nil {
		return err
	}
	if _, err := s.Engagement(eng); err != nil {
		return err
	}
	if ok, err := s.Sees(u, eng); err != nil || !ok {
		return cmpErr(err, ErrNotFound)
	}
	l := s.engLock(eng)
	l.Lock()
	defer l.Unlock()
	if err := s.writable(eng); err != nil { // under the lock, as Archive
		return err
	}
	rel := scopePath(eng)
	prev, err := s.readFile(rel)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	cur, err := ParseScope(prev)
	if err != nil {
		return err
	}
	if base != "" && TargetsHash(cur.List(list)) != base {
		return ErrConflict
	}
	if slices.Equal(rows, cur.List(list)) {
		return nil
	}
	var v any // none: no key
	if len(rows) > 0 {
		v = rows
	}
	next, err := finding.SpliceKey(string(prev), key, v)
	if err != nil {
		return errScopeUnspliced
	}
	// the file must read back as the rows saved, with the other list kept
	want := cur
	if list == TargetsIn {
		want.Targets = rows
	} else {
		want.OutOfScope = rows
	}
	if got, err := ParseScope([]byte(next)); err != nil || !slices.Equal(got.Targets, want.Targets) || !slices.Equal(got.OutOfScope, want.OutOfScope) {
		return errScopeUnspliced
	}
	if err := s.root.MkdirAll(path.Dir(rel), 0o700); err != nil {
		return err
	}
	if err := s.writeFile(rel, []byte(next)); err != nil {
		return err
	}
	return s.commit(map[string][]byte{rel: prev}, msg, u.GitAuthor(), "")
}
