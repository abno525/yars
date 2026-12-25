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
// username: the checks refuse it at the next change of the key. Until then
// Meta.coAuthorsRaw or foundByRaw has the value itself.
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

// stands reports whether an entry stands for a value that is no name (nameOf).
func stands(entry string) bool { return strings.HasPrefix(entry, "!!") }

// rawNames is the value of key in the front matter n, read as names, when an
// entry of names only stands for a part of it; else nil. A value that YAML
// cannot decode (a key twice, a list that holds itself) gives nil too: 1.0 did
// not open such a file.
func rawNames(n *yaml.Node, key string, names Names) any {
	var raw map[string]any
	if !slices.ContainsFunc(names, stands) || n.Decode(&raw) != nil {
		return nil
	}
	return raw[key]
}

// withRawNames is m to be encoded, with the co_authors and found_by values as
// they were read in place of the entries that only stand for them.
func (m *Meta) withRawNames() any {
	raws := map[string]any{}
	if m.coAuthorsRaw != nil && slices.ContainsFunc(m.CoAuthors, stands) {
		raws["co_authors"] = m.coAuthorsRaw
	}
	if m.foundByRaw != nil && slices.ContainsFunc(m.FoundBy, stands) {
		raws["found_by"] = m.foundByRaw
	}
	var all yaml.Node
	if len(raws) == 0 || all.Encode(m) != nil {
		return m
	}
	for i := 0; i+1 < len(all.Content); i += 2 {
		v, ok := raws[all.Content[i].Value]
		if !ok {
			continue
		}
		var raw yaml.Node
		if raw.Encode(v) != nil {
			return m
		}
		all.Content[i+1] = &raw
	}
	return &all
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
	return slices.DeleteFunc(m.CoAuthors.usernames(), func(n string) bool { return n == m.Author })
}

// FinderNames are who found it, usernames only, each once: the author too when
// others did as well. None: the author alone did. A finder has no rights by it.
func (m Meta) FinderNames() []string {
	out := m.FoundBy.usernames()
	if len(out) == 0 || len(out) == 1 && out[0] == m.Author {
		return nil
	}
	return out
}

// IsFinder reports whether name found it: one of FinderNames, else the author.
func (m Meta) IsFinder(name string) bool {
	if l := m.FinderNames(); len(l) > 0 {
		return slices.Contains(l, name)
	}
	return name != "" && name == m.Author
}

// usernames are the entries of n that are usernames, each once.
func (n Names) usernames() []string {
	var out []string
	for _, x := range n {
		if ValidName(x) && !slices.Contains(out, x) {
			out = append(out, x)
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
