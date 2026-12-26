package store

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/gitrepo"
)

const noTesters = "testers must be one line of at most 200 characters, without hidden characters (or a list of names)"

// The key was unknown before there was the line, so a file may hold anything
// there: every form loads. What cannot print is refused when it is set, and
// stays when it was there.
func TestEngagementTestersValues(t *testing.T) {
	long := strings.Repeat("ä", 200)
	for src, want := range map[string]struct {
		read NameLine
		ok   bool
	}{
		"":                                      {"", true},
		"testers: Alice Example, Ben Smith\n":   {"Alice Example, Ben Smith", true},
		"testers: [Alice Example, Ben Smith]\n": {"Alice Example, Ben Smith", true},
		"testers:\n  - Alice Example\n  - Ben Smith\n": {"Alice Example, Ben Smith", true},
		"testers:\n  - Alice Example\n  -\n  - \"\"\n": {"Alice Example", true},
		"testers: |\n  Alice Example\n":                {"Alice Example", true},
		"testers: \"a\\tb\"\n":                         {"a\tb", true},
		"testers: 42\n":                                {"42", true},
		"testers: " + long + "\n":                      {NameLine(long), true},
		"testers:\n":                                   {"", true},
		"testers: ~\n":                                 {"", true},
		"testers: \"\"\n":                              {"", true},
		"testers: \"  \"\n":                            {"", true},
		"testers: []\n":                                {"", true},
		"Testers: Alice Example\n":                     {"", true},
		"testers: {lead: alice}\n":                     {"~", false},
		"testers: [{name: alice}]\n":                   {"~", false},
		"testers: [[alice]]\n":                         {"~", false},
		"testers: [&a alice, *a]\n":                    {"~", false},
		"testers: \"~\"\n":                             {"~", false},
		"testers: " + long + "ä\n":                     {NameLine(long + "ä"), false},
		"testers: \"a\\nb\"\n":                         {"a\nb", false},
		"testers: [\"a\\nb\", c]\n":                    {"a\nb, c", false},
		"testers: \"a\\u0007b\"\n":                     {"a\ab", false},
		"testers: \"a\\u202Eb\"\n":                     {"a\u202eb", false},
	} {
		e, err := ParseEngagement([]byte("name: A\ntype: pentest\n" + src))
		if err != nil || e.Testers != want.read || e.Name != "A" {
			t.Errorf("%q: %+v %v, want the testers %q", src, e, err, want.read)
			continue
		}
		typed := string(want.read)
		if !want.ok {
			typed = ""
		}
		if got := e.TypedTesters(); got != typed {
			t.Errorf("%q: typed %q, want %q", src, got, typed)
		}
		prev := e
		prev.Testers = "somebody else"
		for what, p := range map[string]*Engagement{"a new engagement": nil, "a change": &prev} {
			ps := engagementProblems(p, e)
			if want.ok && len(ps) != 0 || !want.ok && (len(ps) != 1 || ps[0] != noTesters) {
				t.Errorf("%q, %s: problems %q", src, what, ps)
			}
		}
		same := e
		if ps := engagementProblems(&same, e); len(ps) != 0 {
			t.Errorf("%q, as it was: problems %q", src, ps)
		}
	}
}

// A director names the testers in the engagement's Settings: the testers key of
// engagement.yaml, with one commit each time. The rest of the file stays, and a
// value that cannot print stays until somebody types another.
func TestUpdateEngagementTesters(t *testing.T) {
	s, dir := withEngagement(t)
	const hand = "# kept by the delivery team\nname: ACME web\ntype: pentest\nbrand: acme # theirs\n"
	pushEngagementYAML(t, s, dir, hand)
	now := func() Engagement {
		t.Helper()
		e, err := s.Engagement(eng)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	save := func(what, want string, change func(e *Engagement)) {
		t.Helper()
		head := last(t, dir, "%H")
		e := now()
		change(&e)
		if err := s.UpdateEngagement(e, uDora); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got := engFile(t, dir); got != want {
			t.Fatalf("%s:\n%s\nwant:\n%s", what, got, want)
		}
		if got := last(t, dir, "%P|%an|%s"); got != head+"|dora|engagement "+eng+": settings" {
			t.Fatalf("%s: not one commit: %s", what, got)
		}
	}
	save("set", hand+"testers: Alice Example, Ben Smith\n", func(e *Engagement) { e.Testers = " Alice \u202eExample, Ben Smith " })
	save("changed", hand+"testers: Alice Example\n", func(e *Engagement) { e.Testers = "Alice Example" })
	e := now()
	e.Testers = "carol"
	if err := s.UpdateEngagement(e, uAlice); !denied(err) {
		t.Fatalf("a pentester: %v", err)
	}
	e.Testers = NameLine(strings.Repeat("x", 201))
	if err := s.UpdateEngagement(e, uDora); !errors.Is(err, ErrInvalidValue) || !strings.HasSuffix(err.Error(), ": "+noTesters) {
		t.Fatalf("201 characters: %v", err)
	}
	save("cleared", hand, func(e *Engagement) { e.Testers = "  " })

	renamed := strings.Replace(hand, "name: ACME web", "name: ACME portal", 1)
	for _, old := range []string{"testers:\n  lead: alice # ours\n  rest: [bob]\n", "testers: \"a\\u202Eb\"\n", "testers: [ Alice Example,  Ben Smith ]\n"} {
		pushEngagementYAML(t, s, dir, hand+old)
		save("another value beside "+old, renamed+old, func(e *Engagement) { e.Name = "ACME portal" })
		save("typed over "+old, renamed+"testers: Carol\n", func(e *Engagement) { e.Testers = "Carol" })
	}
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	e = now()
	e.Testers = "dora"
	if err := s.UpdateEngagement(e, uDora); !errors.Is(err, ErrArchived) {
		t.Fatalf("an archived engagement: %v", err)
	}
}

// accounts adds us to s, but for who is there already (ready's reviewers), and
// those of them in team to the test engagement.
func accounts(t *testing.T, s *Store, us []config.User, team ...string) {
	t.Helper()
	for _, u := range us {
		if _, ok, err := s.db.User(u.Username); err != nil {
			t.Fatal(err)
		} else if ok {
			continue
		}
		if err := s.db.AddUser(u); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.db.AddMembers(eng, team...); err != nil {
		t.Fatal(err)
	}
}

// Nobody named the testers: they are the pentesters on the team, and those who
// wrote a finding and left it. A director or a reviewer is named only when
// there is nobody else.
func TestTestersLine(t *testing.T) {
	s, _ := withEngagement(t)
	accounts(t, s, []config.User{uAlice, uBob, uDora, {Username: "pen2", Role: "pentester"}, {Username: "away", Role: "pentester", Disabled: true}, {Username: "left", Role: "pentester"}})
	for _, c := range []struct {
		what          string
		team, authors []string
		typed         NameLine
		want          string
	}{
		{"two pentesters, one without a finding", []string{"pen2", "alice"}, []string{"alice", "alice"}, "", "alice, pen2"},
		{"a reviewer and a director on the team", []string{"alice", "bob", "dora"}, nil, "", "alice"},
		{"a director as author", []string{"alice"}, []string{"dora", "alice"}, "", "alice"},
		{"an author who left the team", []string{"alice"}, []string{"left"}, "", "alice, left"},
		{"an author without an account", []string{"pen2"}, []string{"gone", ""}, "", "gone, pen2"},
		{"a disabled pentester", []string{"away", "alice"}, nil, "", "alice, away"},
		{"nobody on the team", nil, []string{"pen2", "alice"}, "", "alice, pen2"},
		{"only a director", []string{"dora", "bob"}, []string{"dora"}, "", "dora"},
		{"a director, and an author who left the team", []string{"dora"}, []string{"dora", "left"}, "", "left"},
		{"nobody at all", []string{"bob"}, nil, "", ""},
		{"a typed line", []string{"alice"}, []string{"alice"}, "Carol, Alice Example", "Carol, Alice Example"},
		{"a line that does not print", []string{"alice"}, nil, "~", "alice"},
	} {
		was, err := s.db.Members(eng)
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range was {
			if err := s.db.RemoveMember(eng, u); err != nil {
				t.Fatal(err)
			}
		}
		accounts(t, s, nil, c.team...)
		e, err := s.Engagement(eng)
		if err != nil {
			t.Fatal(err)
		}
		e.Testers = c.typed
		if got, err := s.Testers(e, c.authors, nil); err != nil || got != c.want {
			t.Errorf("%s: %q %v, want %q", c.what, got, err, c.want)
		}
	}
	s.db.Close()
	if got, err := s.Testers(Engagement{ID: eng, Type: "pentest"}, []string{"alice"}, nil); err == nil {
		t.Errorf("a team that cannot be read: %q", got)
	}
	if got, err := s.Testers(Engagement{ID: eng, Type: "pentest", Testers: "Carol"}, nil, nil); err != nil || got != "Carol" {
		t.Errorf("a typed line needs no team: %q %v", got, err)
	}
}

// 1.0 took any word under co_authors: a co-author is named when there is an
// account of that name, or was one. An author always had one.
func TestTestersCoAuthorNames(t *testing.T) {
	s, _ := withEngagement(t)
	accounts(t, s, []config.User{uAlice, uDora, {Username: "left", Role: "pentester"}, {Username: "gone", Role: "pentester"}}, "alice")
	if err := s.db.DeleteUser("gone"); err != nil {
		t.Fatal(err)
	}
	co := []string{"none", "TBD", "left", "gone", "dora", "alice"}
	for typ, want := range map[string]string{"pentest": "alice, gone, left, old", "retest": "alice, dora, gone, left, old"} {
		if got, err := s.Testers(Engagement{ID: eng, Type: typ}, []string{"alice", "old"}, nil, co...); err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", typ, got, err, want)
		}
	}
	// nobody else to name: not even then
	if err := s.db.RemoveMember(eng, "alice"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Testers(Engagement{ID: eng, Type: "pentest"}, []string{"dora"}, nil, "none"); err != nil || got != "dora" {
		t.Errorf("a director and a word: %q %v", got, err)
	}
	s.db.Close()
	if got, err := s.Testers(Engagement{ID: eng, Type: "retest"}, []string{"alice"}, nil, "none"); err == nil {
		t.Errorf("accounts that cannot be read: %q", got)
	}

	simple, _ := newSimpleStore(t)
	accounts(t, simple, []config.User{sAnna, sBen}, "anna")
	if got, err := simple.Testers(Engagement{ID: eng, Type: "pentest"}, []string{"anna"}, nil, "ben", "none"); err != nil || got != "anna, ben" {
		t.Errorf("the simple workflow: %q %v", got, err)
	}
}

// In the simple workflow nobody is a pentester: everyone on the team tested.
func TestTestersSimple(t *testing.T) {
	s, _ := newSimpleStore(t)
	accounts(t, s, []config.User{sAnna, sBen}, "ben", "anna")
	e, err := s.Engagement(eng)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Testers(e, []string{"gone"}, nil); err != nil || got != "anna, ben, gone" {
		t.Errorf("%q %v", got, err)
	}
}

// An assistant is no tester: the line that is worked out never has an MCP
// account, whether it is on the team, wrote or found something. A typed line
// may name anybody.
func TestTestersWithoutMCPAccounts(t *testing.T) {
	bot := config.User{Username: "bot", Role: "pentester", MCP: true}
	s, _ := withEngagement(t)
	accounts(t, s, []config.User{uAlice, uDora, bot}, "alice", "bot")
	simple, _ := newSimpleStore(t)
	accounts(t, simple, []config.User{sAnna, sBen, bot}, "anna", "bot")
	for _, c := range []struct {
		what         string
		s            *Store
		typ          string
		authors      []string
		finders, co  []string
		typed, wants string
	}{
		{"on the team", s, "pentest", nil, nil, nil, "", "alice"},
		{"an author, a finder, a co-author", s, "pentest", []string{"bot"}, []string{"bot"}, []string{"bot"}, "", "alice"},
		{"a retest", s, "retest", []string{"bot", "dora"}, []string{"bot"}, []string{"bot"}, "", "dora"},
		{"a retest it wrote alone", s, "retest", []string{"bot"}, nil, nil, "", ""},
		{"the simple workflow", simple, "pentest", []string{"bot"}, []string{"bot"}, nil, "", "anna"},
		{"a typed line", s, "pentest", nil, nil, nil, "Alice, bot", "Alice, bot"},
	} {
		e := Engagement{ID: eng, Type: c.typ, Testers: NameLine(c.typed)}
		if got, err := c.s.Testers(e, c.authors, c.finders, c.co...); err != nil || got != c.wants {
			t.Errorf("%s: %q %v, want %q", c.what, got, err, c.wants)
		}
	}
	// nobody else to name: not even then
	if err := s.db.RemoveMember(eng, "alice"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Testers(Engagement{ID: eng, Type: "pentest"}, []string{"bot"}, nil); err != nil || got != "" {
		t.Errorf("it alone: %q %v", got, err)
	}
}

// A retest starts with its source's team, and one person may have done it: it
// names the authors of its copies. The line its source has is not its own.
func TestTestersRetest(t *testing.T) {
	s, dir := srcFixture(t)
	accounts(t, s, []config.User{uAlice, uCarol}, "alice")
	pushEngagementYAML(t, s, dir, "name: ACME web\ntype: pentest\ntesters: Alice Example\n")
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "carol", uDora); err != nil {
		t.Fatal(err)
	}
	e, err := s.Engagement("rt")
	if err != nil || e.Testers != "" {
		t.Fatalf("the retest: %+v %v", e, err)
	}
	if team, err := s.Members("rt"); err != nil || !slices.Equal(team, []string{"alice", "bob", "carol"}) { // bob reviews the source
		t.Fatalf("its team: %v %v", team, err)
	}
	refs, err := s.ListFindings("rt")
	if err != nil {
		t.Fatal(err)
	}
	var authors []string
	for _, ref := range refs {
		authors = append(authors, ref.F.Meta.Author)
	}
	if got, err := s.Testers(e, authors, nil); err != nil || got != "carol" {
		t.Errorf("%q %v", got, err)
	}
}

// A clone has no team: the authors.
func TestTestersWithoutDatabase(t *testing.T) {
	r, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := New(r, config.Default(), nil)
	if got, err := s.Testers(Engagement{ID: eng, Type: "pentest"}, []string{"pen2", "alice", "pen2"}, nil); err != nil || got != "alice, pen2" {
		t.Errorf("%q %v", got, err)
	}
}

// The AI switch leaves the testers as they are, whatever their shape.
func TestSetEngagementAIKeepsTesters(t *testing.T) {
	s, dir := withEngagement(t)
	for _, line := range []string{"testers: Alice Example\n", "testers: [Alice Example, Ben Smith]\n", "testers:\n  lead: alice\n"} {
		text := "name: ACME web\ntype: pentest\n" + line + "brand: acme\n"
		pushEngagementYAML(t, s, dir, text)
		if err := s.SetEngagementAI(eng, false, uDora); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		if got := engFile(t, dir); got != text+"ai: \"off\"\n" {
			t.Errorf("%q off:\n%s", line, got)
		}
		if err := s.SetEngagementAI(eng, true, uDora); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		if got := engFile(t, dir); got != text {
			t.Errorf("%q on:\n%s", line, got)
		}
	}
}

// A renamed severity leaves them too.
func TestRenameSeverityKeepsTesters(t *testing.T) {
	s, dir := withEngagement(t)
	const text = "name: ACME web\ntype: pentest\nrisk: low\ntesters: [Alice Example, Ben Smith]\n"
	if err := os.WriteFile(filepath.Join(dir, "engagements", eng, "engagement.yaml"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RenameNames("severity", map[string]string{"low": "minor"}, alice); err != nil {
		t.Fatal(err)
	}
	if got := engFile(t, dir); got != strings.Replace(text, "low", "minor", 1) {
		t.Fatalf("engagement.yaml:\n%s", got)
	}
}
