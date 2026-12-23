package rules

import (
	"bytes"
	"io"
	"slices"

	"gopkg.in/yaml.v3"
)

// Without returns rule file b without the engagements that see says no to: a
// rule limited to such engagements only is left out, one that names others too
// keeps the rest. A file that names none is returned as it is. ok is false
// when nothing of it may be given away: it does not load, or no rule is left.
//
// A file that loses something is written anew from its rules, so that no
// comment, anchor or alias of the old one stays: a comment beside such a rule
// often names the client.
func Without(b []byte, see func(id string) bool) (out []byte, ok bool) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	var doc yaml.Node
	switch err := dec.Decode(&doc); {
	case err == io.EOF:
		return b, true // empty, or comments only
	case err != nil:
		return nil, false
	}
	// the loader reads the first document only: nobody would see what a
	// second one says
	if err := dec.Decode(new(yaml.Node)); err != io.EOF {
		return nil, false
	}
	var all []Rule // as Set.add reads it
	if err := doc.Decode(&all); err != nil {
		return nil, false
	}
	list := doc.Content[0]
	if list.Kind != yaml.SequenceNode {
		return b, true // null: a file without rules
	}
	var keep []Rule
	changed := false
	for _, n := range list.Content {
		var r Rule
		if !plainRule(n) || n.Decode(&r) != nil {
			changed = true
			continue
		}
		if len(r.Engagements) > 0 {
			mine := slices.DeleteFunc(slices.Clone(r.Engagements), func(id string) bool { return !see(id) })
			changed = changed || len(mine) < len(r.Engagements)
			if len(mine) == 0 {
				continue // never without a limit: it would be a rule for all
			}
			r.Engagements = mine
		}
		changed = changed || mergesInline(n)
		keep = append(keep, r)
	}
	switch {
	case !changed:
		return b, true
	case len(keep) == 0:
		return nil, false
	}
	out, err := Pack(keep)
	return out, err == nil
}

// plainRule reports whether n is a rule with keys the server knows. One with
// another key does not run (Set.add), and the key may be a misspelt
// engagements.
func plainRule(n *yaml.Node) bool {
	if n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	if n.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if k := n.Content[i]; k.Kind != yaml.ScalarNode || k.Value != "<<" && !ruleKeys[k.Value] {
			return false
		}
	}
	var raw map[string]any // with the merged keys
	return n.Decode(&raw) == nil && len(unknownKeys(raw)) == 0
}

// mergesInline reports whether rule n merges keys that are written in it (<<:
// {…}): those the rule sets itself are not read, and could name anyone.
func mergesInline(n *yaml.Node) bool {
	if n.Kind == yaml.AliasNode {
		return false // checked where it stands
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == "<<" && n.Content[i+1].Kind != yaml.AliasNode {
			return true
		}
	}
	return false
}
