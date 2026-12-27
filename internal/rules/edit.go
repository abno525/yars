package rules

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	"gopkg.in/yaml.v3"
)

// Builtin is a built-in check a rule can name.
type Builtin struct{ ID, Name string }

// Builtins lists the built-in checks in the order the editor shows them.
var Builtins = []Builtin{
	{"table-cells-no-backticks", "No backticks in tables"},
	{"cvss-explained", "CVSS reasons filled in"},
	{"not-empty", "Not empty"},
}

// KindName is the rule's kind: pattern, builtin, script or ai.
func (r Rule) KindName() string {
	switch {
	case r.RegexForbid != "" || r.RegexRequire != "":
		return "pattern"
	case r.Check != "":
		return "builtin"
	case r.Script != "":
		return "script"
	case r.AI != "":
		return "ai"
	}
	return ""
}

// On reports whether the rule is enabled (the default).
func (r Rule) On() bool { return r.Enabled == nil || *r.Enabled }

// Validate checks the rule as Load would (id, level, one kind, a valid
// regex, a known check and target).
func (r Rule) Validate() error { return r.prepare() }

// fileOf is r as written to a file: enabled only when it is off.
func fileOf(r Rule) Rule {
	if r.On() {
		r.Enabled = nil
	}
	return r
}

// encode writes v as the rule files are written, with an indent of 2.
func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// errDocuments is the error of a rule file or a pack with rules after a
// second "---": a YAML reader takes the first document and says nothing of
// the rest.
var errDocuments = errors.New("more than one YAML document (---)")

// unmarshal reads b, a rule file or a pack, into v. An empty document after
// the first, as a "---" at the end makes one, loses nothing and is let be.
func unmarshal(b []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	for {
		var next yaml.Node
		if err := dec.Decode(&next); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		if len(next.Content) != 1 || next.Content[0].Tag != "!!null" {
			return errDocuments
		}
	}
}

// SetRule edits the content b of a rule file: the rule with id is replaced
// by r in place, r is appended when id is "" or absent, and the rule is
// removed when r is nil. Other rules and comments are kept. A file left
// without rules comes back nil.
func SetRule(b []byte, id string, r *Rule) ([]byte, error) {
	var doc yaml.Node
	if len(bytes.TrimSpace(b)) > 0 {
		if err := unmarshal(b, &doc); err != nil {
			return nil, err
		}
	}
	var seq *yaml.Node
	switch {
	case doc.Kind == yaml.DocumentNode && len(doc.Content) == 1 && doc.Content[0].Kind == yaml.SequenceNode:
		seq = doc.Content[0]
	case doc.Kind == 0 || (doc.Kind == yaml.DocumentNode && len(doc.Content) == 0):
		seq = &yaml.Node{Kind: yaml.SequenceNode}
		doc = yaml.Node{Kind: yaml.DocumentNode, HeadComment: doc.HeadComment, Content: []*yaml.Node{seq}}
	default:
		return nil, errors.New("the rule file is not a list of rules")
	}
	at := -1
	for i, n := range seq.Content {
		if id != "" && n.Kind == yaml.MappingNode {
			for j := 0; j+1 < len(n.Content); j += 2 {
				if n.Content[j].Value == "id" && n.Content[j+1].Value == id {
					at = i
				}
			}
		}
	}
	if r == nil {
		if at < 0 {
			return nil, fmt.Errorf("rule %s not found", id)
		}
		seq.Content = slices.Delete(seq.Content, at, at+1)
	} else {
		var n yaml.Node
		if err := n.Encode(fileOf(*r)); err != nil {
			return nil, err
		}
		if at >= 0 {
			n.HeadComment, n.LineComment, n.FootComment = seq.Content[at].HeadComment, seq.Content[at].LineComment, seq.Content[at].FootComment
			seq.Content[at] = &n
		} else {
			seq.Content = append(seq.Content, &n)
		}
	}
	if len(seq.Content) == 0 {
		return nil, nil
	}
	return encode(&doc)
}

// Retarget edits the content b of a rule file: every rule whose target is a
// key of to gets that key's value as its target (a section or details row
// was renamed). One lookup per rule, so two names that swap do not chain.
// Only the target's value changes, written by the YAML encoder (a name with
// a colon or a quote cannot change the file's structure); the other keys,
// the other rules, rules that are off and the comments are kept. n is how
// many rules changed; with none, b comes back as it is. A file that is no
// list of rules is an error.
func Retarget(b []byte, to map[string]string) (out []byte, n int, err error) {
	var doc yaml.Node
	if len(bytes.TrimSpace(b)) == 0 {
		return b, 0, nil
	}
	if err := unmarshal(b, &doc); err != nil {
		return nil, 0, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.SequenceNode {
		return nil, 0, errors.New("the rule file is not a list of rules")
	}
	for _, r := range doc.Content[0].Content {
		if r.Kind != yaml.MappingNode {
			continue
		}
		for j := 0; j+1 < len(r.Content); j += 2 {
			k, v := r.Content[j], r.Content[j+1]
			if k.Value != "target" || v.Kind != yaml.ScalarNode {
				continue
			}
			if now, ok := to[v.Value]; ok && now != v.Value {
				v.SetString(now)
				n++
			}
		}
	}
	if n == 0 {
		return b, 0, nil
	}
	if out, err = encode(&doc); err != nil {
		return nil, 0, err
	}
	return out, n, nil
}

// Rule finds a loaded rule by id.
func (e *Engine) Rule(id string) (Rule, bool) {
	return e.Rules().Find(id)
}

// RunRule runs one rule (even a disabled one, scripts and AI included) on
// a finding document within the time budget, and stores no check run. It
// shares the script and AI results a check keeps. A rule limited
// to engagements runs on any finding here, as a rule that is off does. An AI
// rule on a finding whose engagement takes no AI does not run: the answer is
// one notice with the words (Doc.AIOff), never "no hits".
func (e *Engine) RunRule(ctx context.Context, r Rule, d Doc) []Violation {
	r.Enabled, r.Engagements = nil, nil
	if err := r.prepare(); err != nil {
		return []Violation{{Rule: r.ID, Level: "error", Target: "rules", Message: "rule invalid: " + err.Error()}}
	}
	if why := d.AIOff(); r.AI != "" && why != "" {
		return []Violation{{Rule: r.ID, Level: "warning", Target: "ai", Message: why}}
	}
	if e.Budget > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, e.Budget)
		defer cancel()
	}
	_, at := e.currentAt()
	set := &Set{Dir: e.Dir, Rules: []Rule{r}}
	return set.Run(withVersion(ctx, at), d, e.conf(), All, e.Runner)
}
