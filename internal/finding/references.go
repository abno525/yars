package finding

import (
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// References is the front matter key references: a list of IDs. A file from
// before YARS knew the key may have anything there. It is read all the same
// and written back as it was; the checks say what is wrong with it.
type References struct {
	items []string
	other bool // not a list of texts
	raw   any  // the value as read (nil: no key)
}

// NewReferences is the list ids.
func NewReferences(ids ...string) References {
	if len(ids) == 0 {
		return References{}
	}
	return References{items: slices.Clone(ids), raw: slices.Clone(ids)}
}

// Items are the list's texts as written. A value that is not a list is one
// text; an item that is not a text is its YAML on one line.
func (r References) Items() []string { return slices.Clone(r.items) }

// IsList reports whether the value is a list of texts, or is not there.
func (r References) IsList() bool { return !r.other }

// Equal reports whether both hold the same texts in the same order, and both
// or neither as a list. Values that are no lists must also be the same as
// YAML: 89 and "89" have one text. (reflect.DeepEqual would not do: .nan is
// not equal to itself.)
func (r References) Equal(o References) bool {
	if r.other != o.other || !slices.Equal(r.items, o.items) {
		return false
	}
	return !r.other || asYAML(r.raw) == asYAML(o.raw)
}

// asYAML is a value that was read, in one layout.
func asYAML(v any) string {
	b, _ := yaml.Marshal(v)
	return string(b)
}

// IsZero reports whether there is no such key: then none is written.
func (r References) IsZero() bool { return r.raw == nil }

// MarshalYAML gives the value as it was read.
func (r References) MarshalYAML() (any, error) { return r.raw, nil }

// UnmarshalYAML reads any value.
func (r *References) UnmarshalYAML(n *yaml.Node) error {
	*r = References{}
	if err := n.Decode(&r.raw); err != nil {
		return err
	}
	if n.Kind != yaml.SequenceNode {
		r.other = true
		r.add(oneLine(n))
		return nil
	}
	for _, x := range n.Content {
		if x.Kind == yaml.AliasNode {
			x = x.Alias
		}
		if x.Kind == yaml.ScalarNode && x.ShortTag() == "!!str" {
			r.items = append(r.items, x.Value)
			continue
		}
		r.other = true
		r.add(oneLine(x))
	}
	return nil
}

// add takes the text of a value that is none; an empty one says nothing.
func (r *References) add(text string) {
	if text != "" {
		r.items = append(r.items, text)
	}
}

// oneLine is the value n on one line: a scalar as written, anything else as
// YAML, null as nothing.
func oneLine(n *yaml.Node) string {
	if n.ShortTag() == "!!null" {
		return ""
	}
	text := n.Value
	if n.Kind != yaml.ScalarNode {
		var v any
		if n.Decode(&v) == nil {
			text = asYAML(v)
		}
	}
	return strings.Join(strings.Fields(text), " ")
}
