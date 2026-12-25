package policy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

const (
	coWho    = "only the author, a director or a lead can change co_authors"
	coStatus = "co_authors can only change in draft or verification"
	coTeam   = " is not an enabled account on this engagement's team"
	coReview = " reviews this finding; remove them as a reviewer first"
)

// server changes the server's copy of F-001 as a commit of its own, whoever
// may, and clones it.
func (f *fx) server(fn func(*finding.Finding)) {
	f.t.Helper()
	editMeta(f.repo().Dir, fn)
	git(f.t, f.repo().Dir, "commit", "-qam", "server")
	f.reclone()
}

// refused compares the problems, without the commit and the file they name.
func refused(t *testing.T, what string, ps []string, want ...string) {
	t.Helper()
	var got []string
	for _, p := range ps {
		_, p, _ = strings.Cut(p, "/finding.md: ")
		got = append(got, p)
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s: %q, want %q", what, got, want)
	}
}

func coAuthors(names ...string) func(string) {
	var v any
	if len(names) > 0 {
		v = names
	}
	return func(d string) { editMeta(d, set("co_authors", v)) }
}

// Only the author and directors choose the co-authors, and by the names of
// enabled accounts on the team. What is on the server already is no change.
func TestPolicyCoAuthors(t *testing.T) {
	more := append(slices.Clone(users), config.User{Username: "eve", Role: "pentester"}, config.User{Username: "off", Role: "pentester", Disabled: true}, config.User{Username: "pen3", Role: "pentester"})
	start := func(t *testing.T, had ...string) *fx {
		f := newFx(t)
		f.c.Users = more
		f.st.DB().AddMembers("acme", "off", "pen3")
		if len(had) > 0 {
			f.server(set("co_authors", had))
		}
		return f
	}
	text := func(names ...string) func(string) {
		return func(d string) {
			coAuthors(names...)(d)
			editMeta(d, func(fd *finding.Finding) { fd.SetSection("Impact", "More.") })
		}
	}
	for _, c := range []struct {
		name string
		had  []string
		by   string
		edit func(string)
		want []string
	}{
		{"the author adds one", nil, "alice", coAuthors("pen2"), nil},
		{"a director adds one", nil, "dan", coAuthors("pen2", "dora"), nil},
		{"the author takes one off", []string{"pen2"}, "alice", coAuthors(), nil},
		{"a colleague adds themselves", nil, "pen2", coAuthors("pen2"), []string{coWho}},
		{"a colleague learns nothing about a name", nil, "pen2", coAuthors("pen2", "eve", "nobody"), []string{coWho}},
		{"a co-author adds a friend", []string{"pen2"}, "pen2", coAuthors("pen2", "pen3"), []string{coWho}},
		{"a co-author leaves", []string{"pen2"}, "pen2", coAuthors(), []string{coWho}},
		{"a co-author adds one with a text", []string{"pen2"}, "pen2", text("pen2", "pen3"), []string{coWho}},
		{"a co-author changes the text", []string{"pen2"}, "pen2", text("pen2"), nil},
		{"a reviewer adds themselves", nil, "bob", coAuthors("bob"), []string{coWho}},
		{"another order, by a co-author", []string{"pen2", "pen3"}, "pen2", coAuthors("pen3", "pen2"), nil},
		{"nobody by that name, not on the team, disabled", nil, "alice", coAuthors("nobody", "eve", "off"),
			[]string{"co_authors: nobody" + coTeam, "co_authors: eve" + coTeam, "co_authors: off" + coTeam}},
		{"one who was there stays", []string{"eve", "nobody"}, "alice", coAuthors("eve", "nobody", "pen2"), nil},
		{"nine", nil, "alice", coAuthors(strings.Fields("a b c d e f g h i")...), []string{"co_authors takes at most 8 names"}},
		{"a text", nil, "alice", coAuthors("nobody", "the team"), []string{`co_authors: "the team" is not a username`}},
		{"the author", nil, "alice", coAuthors("alice", "nobody"), []string{"co_authors names the author"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := start(t, c.had...)
			refused(t, c.name, f.push(c.by, c.edit), c.want...)
		})
	}

	t.Run("a new finding", func(t *testing.T) {
		f := start(t)
		refused(t, "on the team", f.push("alice", newFinding("F-002-xss", "id: F-002\ntitle: XSS\nauthor: alice\nco_authors: [pen2, bob]\n")))
		f.reclone()
		refused(t, "not on it", f.push("alice", newFinding("F-002-xss", "id: F-002\ntitle: XSS\nauthor: alice\nco_authors: [eve]\n")), "co_authors: eve"+coTeam)
		// being a co-author is no way around the author of a new finding
		f.reclone()
		if ps := f.push("pen2", newFinding("F-002-xss", "id: F-002\ntitle: XSS\nauthor: alice\nco_authors: [pen2]\n")); !has(ps, "author must be you (pen2)") {
			t.Errorf("in a colleague's name: %q", ps)
		}
	})
	t.Run("put right in the next commit", func(t *testing.T) {
		f := start(t)
		f.step("alice", coAuthors("nobody", "pen2"))
		f.step("alice", coAuthors("pen2"))
		if ps := f.check("alice", git(t, f.clone, "rev-parse", "HEAD")); len(ps) != 0 {
			t.Errorf("%q", ps)
		}
	})
	t.Run("a complete finding", func(t *testing.T) {
		f := start(t)
		f.approved()
		refused(t, "a director", f.push("dora", coAuthors("pen2")), coStatus)
	})
	t.Run("a copy that does not parse", func(t *testing.T) {
		f := start(t)
		write(f.repo().Dir, fdir+"/finding.md", "not a finding\n")
		git(t, f.repo().Dir, "commit", "-qam", "break")
		f.reclone()
		good := "---\nid: F-001\ntitle: X\nauthor: alice\nco_authors: [eve]\n---\n"
		refused(t, "a director", f.push("dora", put(fdir+"/finding.md", good)), "co_authors: eve"+coTeam)
	})
	// an error of the database refuses, and says what to do
	t.Run("the team is not read", func(t *testing.T) {
		f := start(t)
		if _, err := f.st.DB().Exec("ALTER TABLE engagement_members RENAME TO gone_members"); err != nil {
			t.Fatal(err)
		}
		refused(t, "a director", f.push("dora", coAuthors("pen2")), "the team could not be read; push again in a moment")
	})
	t.Run("the state is not read", func(t *testing.T) {
		f := start(t)
		if _, err := f.st.DB().Exec("ALTER TABLE reviewers RENAME TO gone_reviewers"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.st.DB().State("acme", "F-001"); err == nil {
			t.Fatal("the state is read")
		}
		if ps := f.push("dora", coAuthors("pen2")); !hasLine(ps, "commit ", "the workflow state of F-001 could not be read; push again in a moment") {
			t.Errorf("%q", ps)
		}
	})
	// yars lint has no accounts and no team; the push is asked
	t.Run("without a database", func(t *testing.T) {
		f := start(t)
		c := &Checker{Cfg: f.c.Cfg, Users: f.c.Users}
		was, n := finding.Meta{ID: "F-001", Status: "draft", Author: "alice"}, finding.Meta{ID: "F-001", Author: "alice", CoAuthors: finding.Names{"nobody"}}
		if ps := c.nameProblems(store.CoAuthorList, user("alice"), "acme", n, &was); len(ps) != 0 {
			t.Errorf("%q", texts(ps))
		}
	})
}

// A reviewer is not made a co-author: their sign-off would be gone, and the
// author could submit past who reviews it.
func TestPolicyCoAuthorsReviewer(t *testing.T) {
	f := newFx(t)
	if err := f.st.SetReviewers("acme", "F-001-sqli", []string{"bob"}, user("alice")); err != nil {
		t.Fatal(err)
	}
	refused(t, "the author", f.push("alice", coAuthors("bob", "pen2")), "co_authors: bob"+coReview)
	f.putState(db.State{Status: "verification", Reviewers: []db.Reviewer{{Name: "bob"}}})
	f.reclone()
	refused(t, "a director", f.push("dora", coAuthors("bob")), "co_authors: bob"+coReview)
	f.reclone()
	refused(t, "in verification, the reviewer", f.push("bob", coAuthors("bob")), coWho)
	f.reclone()
	refused(t, "in verification, a director", f.push("dora", coAuthors("pen2")))
	// one who is on both lists already (a race) blocks nobody
	f.server(set("co_authors", []string{"bob"}))
	refused(t, "on both", f.push("dora", coAuthors("bob", "pen2")))
}

// A renamed folder is no new finding: the list is compared with the one the
// finding had in the old folder.
func TestPolicyCoAuthorsRename(t *testing.T) {
	rename := func(edit func(string)) func(string) {
		return func(d string) {
			edit(d)
			os.Rename(filepath.Join(d, fdir), filepath.Join(d, "findings/F-001-renamed"))
		}
	}
	f := newFx(t)
	f.server(set("co_authors", []string{"left"}))
	if err := f.st.SetReviewers("acme", "F-001-sqli", []string{"bob"}, user("alice")); err != nil {
		t.Fatal(err)
	}
	refused(t, "a co-author who left", f.push("dora", rename(func(string) {})))
	f.reclone()
	refused(t, "a reviewer added", f.push("dora", rename(coAuthors("left", "bob"))), "co_authors: bob"+coReview)
	f.approved()
	refused(t, "of a complete finding", f.push("dora", rename(coAuthors("left", "pen2"))), coStatus)
}

func TestPolicyTemplateCoAuthors(t *testing.T) {
	f := newFx(t).on("")
	const tpl = "---\ntitle: HSTS\nco_authors: [pen2]\n---\n\n## Impact\n\nfirst\n"
	if ps := f.push("dora", put(".yars/templates/hsts.md", tpl)); len(ps) != 1 || !strings.HasSuffix(ps[0], ".yars/templates/hsts.md: a template takes no co_authors; remove it") {
		t.Errorf("%q", ps)
	}
}

// Everyone is a director in the simple workflow: they all choose, among the
// accounts there are.
func TestPolicySimpleCoAuthors(t *testing.T) {
	f := newSimpleFx(t)
	refused(t, "a colleague", f.push("ben", coAuthors("ben")))
	f.reclone()
	refused(t, "no account", f.push("ben", coAuthors("ben", "eve")), "co_authors: eve"+coTeam)
}
