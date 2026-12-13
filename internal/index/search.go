package index

import (
	"maps"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

// Words cuts the text typed into a search into the words a finding must
// hold, lowercased and in the order typed. Words between quotes stay
// together as one, with one space between them; a quote left open runs to
// the end.
func Words(q string) []string {
	var out []string
	for i, part := range strings.Split(strings.ToLower(q), `"`) {
		words := strings.Fields(part)
		if i%2 == 1 { // between two quotes
			words = []string{strings.Join(words, " ")}
		}
		for _, w := range words {
			if w != "" && !slices.Contains(out, w) {
				out = append(out, w)
			}
		}
	}
	return out
}

// flat is s on one line, with one space between words.
func flat(s string) string { return strings.Join(strings.Fields(s), " ") }

// reasonsOf are the texts of the CVSS panel's reasons: an override's, then
// the metrics'.
func reasonsOf(m finding.Meta) []string {
	var out []string
	if _, over := store.Override(m); over {
		out = append(out, m.SeverityReason)
	}
	for _, k := range slices.Sorted(maps.Keys(m.CVSSReasons)) {
		out = append(out, m.CVSSReasons[k])
	}
	return out
}

// bodyOf is what Search looks in besides hayOf: each section, details
// value, asset note and CVSS reason, lowercased and on a line of its own (so
// a phrase cannot run from one into the next). The text before the first
// heading is left out: no page shows it.
func bodyOf(f *finding.Finding) string {
	var lines []string
	add := func(text string) {
		if text = flat(text); text != "" {
			lines = append(lines, text)
		}
	}
	for _, sec := range f.Sections {
		add(sec.Body)
	}
	for _, k := range slices.Sorted(maps.Keys(f.Meta.Details)) {
		add(f.Meta.Details[k])
	}
	for _, a := range f.Meta.Assets {
		add(a.Note)
	}
	for _, reason := range reasonsOf(f.Meta) {
		add(reason)
	}
	return strings.ToLower(strings.Join(lines, "\n"))
}

// holds reports whether the row's finding has every word.
func (r *Row) holds(words []string) bool {
	for _, w := range words {
		if !strings.Contains(r.hay, w) && !strings.Contains(r.body, w) {
			return false
		}
	}
	return true
}

// Search lists the findings that hold every word of words (see Words) in
// their ID, title, assets, details, CVSS reasons or sections: in every
// engagement, or in eng alone. visible is as in Query. Findings copied into
// a retest are left out (they start as the original's text); withdrawn ones
// are in, the caller picks the states. Those whose title holds every word
// come first, then the newest engagement by its start, then the finding's
// number.
func (ix *Index) Search(words []string, eng string, visible map[string]bool) ([]Row, error) {
	if len(words) == 0 {
		return nil, nil
	}
	if err := ix.refresh(); err != nil {
		return nil, err
	}
	ix.mu.RLock()
	engs, ids := ix.engs, ix.order
	ix.mu.RUnlock()
	if eng != "" {
		ids = []string{eng}
	}
	// a Row is large: sort small keys, copy the rows at the end
	type hit struct {
		row   *Row
		start string
		title bool // the title holds every word
	}
	var found []hit
	for _, id := range ids {
		e := engs[id]
		if e == nil || (visible != nil && !visible[id]) {
			continue
		}
		for i := range e.rows {
			r := &e.rows[i]
			if r.IsRetest || !r.holds(words) {
				continue
			}
			title := strings.ToLower(r.Title)
			found = append(found, hit{row: r, start: e.eng.Start,
				title: !slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(title, w) })})
		}
	}
	slices.SortFunc(found, func(a, b hit) int {
		switch {
		case a.title != b.title:
			if a.title {
				return -1
			}
			return 1
		case a.start != b.start:
			return strings.Compare(b.start, a.start) // none ("") comes last
		case a.row.EngID != b.row.EngID:
			return strings.Compare(a.row.EngID, b.row.EngID)
		}
		return store.CompareIDs(a.row.Dir, b.row.Dir)
	})
	out := make([]Row, len(found))
	for i, h := range found {
		out[i] = *h.row
	}
	return out, nil
}
