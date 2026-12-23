package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
			ps := EngagementProblems(p, e)
			if want.ok && len(ps) != 0 || !want.ok && (len(ps) != 1 || ps[0] != noTesters) {
				t.Errorf("%q, %s: problems %q", src, what, ps)
			}
		}
		same := e
		if ps := EngagementProblems(&same, e); len(ps) != 0 {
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
