package rules

import (
	"slices"
	"strings"
	"testing"
)

// onAcme is an account on the engagement acme only.
func onAcme(id string) bool { return id == "acme" }

const (
	forAll  = "- id: all\n  target: title\n  regex_forbid: 'x'\n"
	forBeta = "- id: theirs\n  target: title\n  regex_forbid: 'y'\n  engagements: [beta]\n"
	forAcme = "- id: ours\n  target: title\n  regex_forbid: 'z'\n  engagements: [acme]\n"
)

// ruleIDs are the ids of the rules b loads, which must all be good.
func ruleIDs(t *testing.T, b []byte) []string {
	t.Helper()
	rs, problems := Parse("r.yaml", b)
	if len(problems) > 0 {
		t.Fatalf("problems %+v in\n%s", problems, b)
	}
	var ids []string
	for _, r := range rs {
		ids = append(ids, r.ID)
	}
	return ids
}

func TestWithoutKeepsBytes(t *testing.T) {
	for name, src := range map[string]string{
		"names none":        "# the team's style\n" + forAll + "  # a note\n",
		"names its own":     "# only acme\n" + forAcme + "\n" + forAll,
		"an empty list":     forAll + "  engagements: []\n",
		"an empty file":     "",
		"comments only":     "# nothing yet\n",
		"an alias":          "- id: a\n  message: &m Words\n  regex_forbid: 'x'\n- id: b\n  message: *m\n  regex_forbid: 'y'\n",
		"a rule that fails": "- id: a\n  regex_forbid: '('\n",
	} {
		out, ok := Without([]byte(src), onAcme)
		if !ok || string(out) != src {
			t.Errorf("%s: %v\n%s\nwant\n%s", name, ok, out, src)
		}
	}
}

func TestWithoutDropsRule(t *testing.T) {
	src := "# rules\n" + forAll + "# beta wants this\n" + forBeta + "# not for beta\n" + forAcme
	out, ok := Without([]byte(src), onAcme)
	if !ok || strings.Contains(string(out), "beta") {
		t.Fatalf("%v\n%s", ok, out)
	}
	if ids := ruleIDs(t, out); !slices.Equal(ids, []string{"all", "ours"}) {
		t.Fatalf("rules %v", ids)
	}
}

func TestWithoutTrimsList(t *testing.T) {
	src := strings.Replace(forAcme, "[acme]", "[acme, beta]", 1)
	out, ok := Without([]byte(src), onAcme)
	if !ok || strings.Contains(string(out), "beta") {
		t.Fatalf("%v\n%s", ok, out)
	}
	rs, _ := Parse("r.yaml", out)
	if len(rs) != 1 || !slices.Equal(rs[0].Engagements, []string{"acme"}) {
		t.Fatalf("rules %+v", rs)
	}
}

// What the server does not load itself, or what has no rule left, is not
// given away.
func TestWithoutGivesNothing(t *testing.T) {
	for name, src := range map[string]string{
		"no rule left":              forBeta,
		"no yaml":                   "- id: [\n",
		"no list":                   "id: x\nengagements: [beta]\n",
		"engagements is no list":    "- id: x\n  regex_forbid: 'x'\n  engagements: beta\n",
		"a second document":         forAll + "---\n" + forBeta,
		"a second one that is junk": forAll + "---\n- id: [beta\n",
	} {
		if out, ok := Without([]byte(src), onAcme); ok || out != nil {
			t.Errorf("%s: %v\n%s", name, ok, out)
		}
	}
}

// A rule with a key the server does not know does not run there, and the key
// may be a misspelt engagements.
func TestWithoutUnknownKey(t *testing.T) {
	for _, key := range []string{"engagement: [beta]", "Engagements: [beta]", "~: beta", "1: beta"} {
		src := "- id: typo\n  target: title\n  regex_forbid: 'y'\n  " + key + "\n" + forAll
		out, ok := Without([]byte(src), onAcme)
		if !ok || strings.Contains(string(out), "beta") {
			t.Errorf("%s: %v\n%s", key, ok, out)
			continue
		}
		if ids := ruleIDs(t, out); !slices.Equal(ids, []string{"all"}) {
			t.Errorf("%s: rules %v", key, ids)
		}
	}
}

// A rule limited to others never comes back without its limit.
func TestWithoutNeverWidens(t *testing.T) {
	for _, list := range []string{"[beta]", "\n  - beta", "[beta, gamma]", "[BETA]", "['../beta']", "[Acme]", "[' acme']"} {
		src := strings.Replace(forBeta, "[beta]", list, 1) + forAll
		out, ok := Without([]byte(src), onAcme)
		if ids := ruleIDs(t, out); !ok || !slices.Equal(ids, []string{"all"}) {
			t.Errorf("%s: %v %v\n%s", list, ok, ids, out)
		}
	}
}

// Aliases and merged keys are written out: neither the list under the
// anchor nor the anchor's name stays.
func TestWithoutAlias(t *testing.T) {
	list := "- id: a\n  target: title\n  regex_forbid: 'x'\n  engagements: &beta-names [acme, beta]\n- id: b\n  target: title\n  regex_forbid: 'y'\n  engagements: *beta-names\n"
	merged := "- &beta-rule\n  id: a\n  target: title\n  regex_forbid: 'x'\n  engagements: [beta]\n- <<: *beta-rule\n  id: b\n  engagements: [acme]\n"
	inline := "- <<: {engagements: [beta]}\n  id: b\n  target: title\n  regex_forbid: 'x'\n  engagements: [acme]\n"
	for name, c := range map[string]struct {
		src string
		ids []string
	}{
		"a list":       {list, []string{"a", "b"}},
		"a rule":       {merged, []string{"b"}},
		"a merged map": {inline, []string{"b"}},
	} {
		out, ok := Without([]byte(c.src), onAcme)
		if !ok || strings.Contains(string(out), "beta") {
			t.Errorf("%s: %v\n%s", name, ok, out)
			continue
		}
		rs, problems := Parse("r.yaml", out)
		if len(problems) > 0 || len(rs) != len(c.ids) {
			t.Errorf("%s: %+v %+v", name, rs, problems)
			continue
		}
		for i, r := range rs {
			if r.ID != c.ids[i] || !slices.Equal(r.Engagements, []string{"acme"}) || r.Target != "title" {
				t.Errorf("%s: %+v", name, r)
			}
		}
	}
}

// For a finding of acme the file says the same with and without the rules of
// others, every key of the rules that stay included.
func TestWithoutSameResult(t *testing.T) {
	src := "- id: full\n  level: warning\n  message: 'Say: \"why\" #1'\n  target: section:Impact\n  regex_require: 'a\\b'\n  require_nonempty: true\n  exclude: code\n  enabled: false\n" +
		"- id: long\n  target: sections\n  ai: |\n    Be plain.\n\n      Indented.\n" +
		"- id: sc\n  script: s.sh\n  level: error\n  enabled: true\n" + forAll + forBeta + strings.Replace(forAcme, "[acme]", "[beta, acme]", 1)
	out, ok := Without([]byte(src), onAcme)
	if !ok {
		t.Fatal("nothing left")
	}
	d := doc()
	d.Engagement = "acme"
	of := func(b []byte) []fileRule {
		s := LoadFiles("", map[string][]byte{"r.yaml": b})
		if len(s.Problems) > 0 {
			t.Fatalf("problems %+v in\n%s", s.Problems, b)
		}
		var rs []fileRule
		for _, r := range s.Rules {
			if r.For(d) {
				r.Engagements = nil
				f := fileOf(r)
				f.Enabled = nil // compared below, by what it says
				if !r.On() {
					f.ID += " (off)"
				}
				rs = append(rs, f)
			}
		}
		return rs
	}
	before, after := of([]byte(src)), of(out)
	if len(before) != 5 || len(after) != len(before) {
		t.Fatalf("%d rules, were %d", len(after), len(before))
	}
	for i := range before {
		b, a := before[i], after[i]
		b.Engagements, a.Engagements = nil, nil
		if b.ID != a.ID || b.Level != a.Level || b.Message != a.Message || b.Target != a.Target || b.RegexForbid != a.RegexForbid || b.RegexRequire != a.RegexRequire ||
			b.Check != a.Check || b.Script != a.Script || b.AI != a.AI || b.RequireNonempty != a.RequireNonempty || b.Exclude != a.Exclude {
			t.Errorf("rule %+v, was %+v", a, b)
		}
	}
}
