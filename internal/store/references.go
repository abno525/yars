package store

import (
	"fmt"
	"strings"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/refs"
)

// MaxReferences is the most IDs one finding or template may have.
const MaxReferences = 50

// CleanReferences gives the IDs of rows in their stored spelling: empty rows
// and a second row of the same ID are left out, the order stays.
func CleanReferences(rows []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for i, row := range rows {
		if strings.TrimSpace(row) == "" {
			continue
		}
		id, err := refs.Parse(row)
		if err != nil {
			return nil, fmt.Errorf("%w: reference %d: %w", ErrInvalidValue, i+1, err)
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if len(out) > MaxReferences {
		return nil, fmt.Errorf("%w: at most %d references", ErrInvalidValue, MaxReferences)
	}
	return out, nil
}

// ReferencesProblems is what keeps r from being stored as it is: a push must
// carry what the website would write (CleanReferences).
func ReferencesProblems(r finding.References) []string {
	if !r.IsList() {
		return []string{"references must be a list of IDs, one per line"}
	}
	items := r.Items()
	if len(items) > MaxReferences {
		return []string{fmt.Sprintf("references: at most %d IDs", MaxReferences)}
	}
	var ps []string
	seen := map[string]bool{}
	for i, item := range items {
		id, err := refs.Parse(item)
		why := ""
		switch {
		case err != nil:
			why = err.Error()
		case seen[id]:
			why = id + " is listed twice"
		case id != item:
			why = "write " + id
		}
		seen[id] = true
		if why != "" {
			ps = append(ps, fmt.Sprintf("references: item %d: %s", i+1, why))
		}
	}
	return ps
}

// ReferencesOf are the IDs of m, each once, with their names and pages, and
// the texts that are none (a file from before 1.1, a clone's edit).
func ReferencesOf(m finding.Meta) (known []refs.Ref, other []string) {
	return refs.Split(m.References.Items())
}
