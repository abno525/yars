package store

import (
	"strings"

	"gopkg.in/yaml.v3"
)

// NameLine is the testers line of an engagement as its engagement.yaml has it:
// names as they print, in one line, trimmed. A list of names reads as them
// joined with ", ". A file from before there was the line may hold any value
// there and must still load: another shape reads as "~", which no check accepts
// and no report prints.
type NameLine string

func (l *NameLine) UnmarshalYAML(n *yaml.Node) error {
	*l = "~"
	switch n.Kind {
	case yaml.ScalarNode:
		*l = NameLine(strings.TrimSpace(n.Value))
	case yaml.SequenceNode:
		var names []string
		for _, c := range n.Content {
			if c.Kind != yaml.ScalarNode {
				return nil
			}
			if name := strings.TrimSpace(c.Value); name != "" && c.Tag != "!!null" {
				names = append(names, name)
			}
		}
		*l = NameLine(strings.Join(names, ", "))
	}
	return nil
}

// ok reports whether l can print: it is empty, or one line of at most 200
// characters without hidden ones.
func (l NameLine) ok() bool {
	s := string(l)
	return s == "" || s != "~" && CheckTitle(s) == nil && CleanTitle(s) == s
}

// TypedTesters is the testers line as typed ("" for none, and for one the
// checks refuse).
func (e Engagement) TypedTesters() string {
	if !e.Testers.ok() {
		return ""
	}
	return string(e.Testers)
}
