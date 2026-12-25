package rules

import "testing"

// A rule file as Pack and the editor write it, byte for byte: the keys in one
// order, those without a value left out, the engagements on one line, and
// enabled only on a rule that is off.
func TestRuleAsWritten(t *testing.T) {
	const file = `- id: full
  level: warning
  message: 'Say: "why" #1'
  target: section:Impact
  regex_require: a\b
  require_nonempty: true
  exclude: code
  engagements: [acme, beta]
  enabled: false
- id: forbid
  level: error
  target: text
  regex_forbid: foo
- id: builtin
  level: error
  target: title
  check: not-empty
- id: sc
  level: error
  script: s.sh
- id: long
  level: error
  target: sections
  ai: |
    Be plain.

      Indented.
`
	rs, problems := Parse("r.yaml", []byte(file))
	if len(problems) > 0 || len(rs) != 5 {
		t.Fatalf("%d rules, %+v", len(rs), problems)
	}
	on := true
	rs[1].Enabled = &on // the default is not written
	b, err := Pack(rs)
	if err != nil || string(b) != file {
		t.Errorf("Pack: %v\n%s", err, b)
	}
	if rs[1].Enabled == nil {
		t.Error("Pack changed the rule it was given")
	}
	var edited []byte
	for i := range rs {
		if edited, err = SetRule(edited, "", &rs[i]); err != nil {
			t.Fatal(err)
		}
	}
	if string(edited) != file {
		t.Errorf("SetRule:\n%s", edited)
	}
}
