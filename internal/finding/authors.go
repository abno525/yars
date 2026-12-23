package finding

import (
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// Names is a list of usernames in the front matter. Reading never fails: 1.0
// kept a co_authors key it did not know, whatever its shape.
type Names []string

// UnmarshalYAML reads a list of names, or one name. What is neither a name
// nor an alias of one is the entry "!!map", "!!seq" or "!!null", which is no
// username: the checks refuse it at the next change of the key.
func (n *Names) UnmarshalYAML(v *yaml.Node) error {
	*n = nil
	if v.Kind != yaml.SequenceNode {
		*n = Names{nameOf(v)}
		return nil
	}
	for _, x := range v.Content {
		*n = append(*n, nameOf(x))
	}
	return nil
}

// nameOf is the text of a scalar, or of the one an alias stands for (one step
// and no further: a list can hold itself); else the kind of the value.
func nameOf(v *yaml.Node) string {
	if v.Kind == yaml.AliasNode && v.Alias != nil {
		v = v.Alias
	}
	switch {
	case v.Kind == yaml.MappingNode:
		return "!!map"
	case v.Kind != yaml.ScalarNode:
		return "!!seq"
	case v.ShortTag() == "!!null":
		return "!!null"
	}
	return v.Value
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// ValidName reports whether s has the form of a username (store.ValidID):
// letters, digits, . _ - and no leading dot.
func ValidName(s string) bool { return nameRe.MatchString(s) && !strings.HasPrefix(s, ".") }

// IsAuthor reports whether name is the finding's author or a co-author, who
// has the author's rights. Nobody ("") is none.
func (m Meta) IsAuthor(name string) bool {
	return name != "" && (name == m.Author || slices.Contains(m.CoAuthors, name))
}

// CoAuthorNames are the co-authors in the order of the file: usernames only,
// each once, without the author. CoAuthors can hold any text; what leaves the
// file (index, events, exports, MCP, pages) is this.
func (m Meta) CoAuthorNames() []string {
	var out []string
	for _, n := range m.CoAuthors {
		if ValidName(n) && n != m.Author && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// Authors are the author and then the co-authors (CoAuthorNames).
func (m Meta) Authors() []string {
	if m.Author == "" {
		return m.CoAuthorNames()
	}
	return append([]string{m.Author}, m.CoAuthorNames()...)
}
