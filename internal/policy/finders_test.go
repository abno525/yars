package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

const (
	foundWho     = "only the author, a director or a lead can change found_by"
	foundStatus  = "found_by can only change in draft or verification"
	foundAccount = " is not an enabled account"
)

func foundBy(names ...string) func(string) {
	var v any
	if len(names) > 0 {
		v = names
	}
	return func(d string) { editMeta(d, set("found_by", v)) }
}

// Who may choose the co-authors may credit a finder, by the name of an enabled
// account: also one off the team, and one who reviews the finding.
func TestPolicyFinders(t *testing.T) {
	more := append(slices.Clone(users), config.User{Username: "eve", Role: "pentester"}, config.User{Username: "off", Role: "pentester", Disabled: true})
	start := func(t *testing.T, had ...string) *fx {
		f := newFx(t)
		f.c.Users = more
		if len(had) > 0 {
			f.server(set("found_by", had))
		}
		return f
	}
	for _, c := range []struct {
		name string
		had  []string
		by   string
		edit func(string)
		want []string
	}{
		{"the author, off the team and a reviewer", nil, "alice", foundBy("eve", "bob"), nil},
		{"the author beside another", nil, "alice", foundBy("alice", "eve"), nil},
		{"a director takes one off", []string{"eve"}, "dora", foundBy(), nil},
		{"a colleague credits themselves", nil, "pen2", foundBy("pen2"), []string{foundWho}},
		{"a colleague learns nothing about a name", nil, "pen2", foundBy("nobody"), []string{foundWho}},
		{"another order", []string{"eve", "bob"}, "pen2", foundBy("bob", "eve"), nil},
		{"no account, a disabled one", nil, "alice", foundBy("nobody", "off"), []string{"found_by: nobody" + foundAccount, "found_by: off" + foundAccount}},
		{"one who was there stays", []string{"nobody"}, "alice", foundBy("nobody", "eve"), nil},
		{"nine", nil, "alice", foundBy(strings.Fields("a b c d e f g h i")...), []string{"found_by takes at most 8 names"}},
		{"a text", nil, "alice", foundBy("the team"), []string{`found_by: "the team" is not a username`}},
	} {
		t.Run(c.name, func(t *testing.T) {
			refused(t, c.name, start(t, c.had...).push(c.by, c.edit), c.want...)
		})
	}
	t.Run("a new finding", func(t *testing.T) {
		f := start(t)
		refused(t, "an account", f.push("alice", newFinding("F-002-xss", "id: F-002\ntitle: XSS\nauthor: alice\nfound_by: [eve]\n")))
		f.reclone()
		refused(t, "none", f.push("alice", newFinding("F-002-xss", "id: F-002\ntitle: XSS\nauthor: alice\nfound_by: [nobody]\n")), "found_by: nobody"+foundAccount)
	})
	t.Run("a complete finding", func(t *testing.T) {
		f := start(t)
		f.approved()
		refused(t, "a director", f.push("dora", foundBy("eve")), foundStatus)
	})
	t.Run("without a database", func(t *testing.T) {
		f := start(t)
		c := &Checker{Cfg: f.c.Cfg, Users: f.c.Users}
		was, n := finding.Meta{ID: "F-001", Status: "draft", Author: "alice"}, finding.Meta{ID: "F-001", Author: "alice", FoundBy: finding.Names{"nobody"}}
		if ps := c.nameProblems(store.FinderList, user("alice"), "acme", n, &was); len(ps) != 0 {
			t.Errorf("%q", texts(ps))
		}
	})
	t.Run("a template", func(t *testing.T) {
		f := newFx(t).on("")
		const tpl = "---\ntitle: HSTS\nfound_by: [pen2]\n---\n\n## Impact\n\nfirst\n"
		if ps := f.push("dora", put(".yars/templates/hsts.md", tpl)); len(ps) != 1 || !strings.HasSuffix(ps[0], ".yars/templates/hsts.md: a template takes no found_by; remove it") {
			t.Errorf("%q", ps)
		}
	})
}
