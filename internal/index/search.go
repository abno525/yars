package index

import (
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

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

// folded is s as words are looked for in it: flat and lowercased.
func folded(s string) string { return strings.ToLower(flat(s)) }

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
		if text = folded(text); text != "" {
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
	return strings.Join(lines, "\n")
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
// their ID, title, assets, references, details, CVSS reasons or sections: in
// every engagement, or in eng alone. visible is as in Query. Findings copied
// into a retest are left out (they start as the original's text); withdrawn
// ones are in, the caller picks the states. Those whose title holds every
// word come first, then the newest engagement by its start, then the
// finding's number.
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

// Part is a piece of an excerpt; Hit marks a typed word.
type Part struct {
	Text string
	Hit  bool
}

// The kinds of a Hit: where the word is.
const (
	HitSection = "section"
	HitDetails = "details"
	HitAssets  = "assets"
	HitRefs    = "refs" // a CWE, OWASP or CVE ID
	HitCVSS    = "cvss"
	HitTitle   = "title" // the title, or the ID
)

// Hit is where a search found a finding, and the text there.
type Hit struct {
	Kind  string // HitSection, HitDetails, HitAssets, HitRefs, HitCVSS or HitTitle
	Name  string // the section's name; "" for the others
	Parts []Part
}

// place is one text of a finding, as the file has it.
type place struct{ kind, name, text string }

// placesOf lists the texts of r's finding, whose sections are secs, in the
// order FindHit looks through them.
func placesOf(r Row, secs []finding.Section) []place {
	var out []place
	for _, sec := range secs {
		out = append(out, place{HitSection, sec.Name, sec.Body})
	}
	if r.Meta == nil {
		return out
	}
	for _, k := range slices.Sorted(maps.Keys(r.Meta.Details)) {
		out = append(out, place{kind: HitDetails, text: r.Meta.Details[k]})
	}
	for _, a := range r.Meta.Assets {
		texts := slices.DeleteFunc([]string{a.Host, a.URL, a.Note}, func(s string) bool { return flat(s) == "" })
		out = append(out, place{kind: HitAssets, text: strings.Join(texts, " · ")})
	}
	for _, id := range r.Meta.References.Items() {
		out = append(out, place{kind: HitRefs, text: id})
	}
	for _, reason := range reasonsOf(*r.Meta) {
		out = append(out, place{kind: HitCVSS, text: reason})
	}
	return out
}

// FindHit is where words (see Words) stand in a finding Search found: r is
// its row, secs its sections as the file has them now. The first word that
// stands in a section, a details value, an asset, a reference or a CVSS
// reason decides the place, in that order; the title or the ID is the place
// when no word does. A file that changed since gives the start of its first
// section.
func FindHit(r Row, secs []finding.Section, words []string) Hit {
	places := placesOf(r, secs)
	var texts []string // of places, folded when first looked in
	for _, w := range words {
		for i, p := range places {
			if i == len(texts) {
				texts = append(texts, folded(p.text))
			}
			if !strings.Contains(texts[i], w) {
				continue
			}
			text, pos := "", 0
			if p.kind == HitSection {
				text, pos = plainNear(p.text, texts[i], w, words)
			} else {
				text = flat(p.text)
				pos = runeIndex(text, w)
			}
			return Hit{Kind: p.kind, Name: p.name, Parts: cut(text, pos, words)}
		}
	}
	for _, text := range []string{flat(r.Title), flat(r.ID)} {
		for _, w := range words {
			if pos := runeIndex(text, w); pos >= 0 {
				return Hit{Kind: HitTitle, Parts: cut(text, pos, words)}
			}
		}
	}
	for _, sec := range secs {
		if text := Plain(sec.Body); text != "" {
			return Hit{Kind: HitSection, Name: sec.Name, Parts: cut(text, 0, words)}
		}
	}
	return Hit{Kind: HitTitle, Parts: cut(flat(r.Title), 0, words)}
}

const (
	cutBefore = 24  // characters an excerpt has before the word, at most
	cutMax    = 160 // characters of an excerpt with its ellipses, at most
)

// plainNear is Plain(md) as far as cut reads it around word, and the place
// of word in it: flattening every line of a long section takes most of the
// time of an excerpt. low is md folded. Where Plain drops word (the language
// of a code fence) its next place counts; without one the text is that of
// md's start, and the place 0.
func plainNear(md, low, word string, words []string) (text string, pos int) {
	lines := strings.Split(md, "\n")
	plain := map[int]string{} // the lines flattened so far
	line := func(i int) string {
		l, ok := plain[i]
		if !ok {
			l = Plain(lines[i])
			plain[i] = l
		}
		return l
	}
	// cut marks a word that begins before its end and runs over it
	after := 0
	for _, w := range words {
		after = max(after, cutMax+utf8.RuneCountInString(w))
	}
	// near is the text around w, looked for from the line at on as far as cut
	// may read (-1: not there)
	near := func(at int, w string) (string, int) {
		text, next := line(at), at+1
		grow := func(n int) { // to n characters
			for ; next < len(lines) && utf8.RuneCountInString(text) < n; next++ {
				if l := line(next); text == "" {
					text = l
				} else if l != "" {
					text += " " + l
				}
			}
		}
		pos := runeIndex(text, w)
		if pos < 0 { // a phrase may begin at the line's end
			grow(utf8.RuneCountInString(text) + after)
			if pos = runeIndex(text, w); pos < 0 {
				return "", -1
			}
		}
		grow(pos + after)
		for i := at - 1; i >= 0 && pos <= cutBefore; i-- {
			if l := line(i); l != "" {
				text = l + " " + text
				pos += utf8.RuneCountInString(l) + 1
			}
		}
		return text, pos
	}
	// one space stands between two fields of low, so the fields before word
	// tell its line
	field, from, tried := 0, 0, -1
	at, end := 0, len(strings.Fields(lines[0])) // a line, and the fields up to its end
	for {
		i := strings.Index(low[from:], word)
		if i < 0 {
			return near(0, "")
		}
		field += strings.Count(low[from:from+i], " ")
		for end <= field && at < len(lines)-1 {
			at++
			end += len(strings.Fields(lines[at]))
		}
		if at != tried {
			if text, pos = near(at, word); pos >= 0 {
				return text, pos
			}
			tried = at
		}
		from += i + 1
	}
}

// cut is the piece of text, a single line, around the word at pos: from the
// beginning of a word before it (inside one long word, such as a URL, from
// cutBefore characters before it). Every word of words in the piece is
// marked.
func cut(text string, pos int, words []string) []Part {
	r, low := []rune(text), lowered(text)
	start := 0
	if pos > cutBefore {
		start = pos - cutBefore
		for i := start; i <= pos; i++ {
			if r[i-1] == ' ' {
				start = i
				break
			}
		}
		// no list dash or separator of an asset's texts right after the ellipsis
		for start+2 <= pos && (r[start] == '-' || r[start] == '·') && r[start+1] == ' ' {
			start += 2
		}
	}
	room, end := cutMax, len(r)
	if start > 0 {
		room-- // the ellipsis in front
	}
	more := end-start > room
	if more {
		end = start + room - 1
		for r[end-1] == ' ' {
			end--
		}
	}
	marked := make([]bool, end) // from start on
	for _, w := range words {
		n := utf8.RuneCountInString(w)
		for at := start; n > 0 && at < end; at++ {
			// a word that runs over the end is marked up to it
			i := indexRunes(low[at:min(end+n-1, len(low))], w)
			if i < 0 {
				break
			}
			at += i
			for k := at; k < min(at+n, end); k++ {
				marked[k] = true
			}
		}
	}
	var out []Part
	add := func(text string, hit bool) {
		if n := len(out); n > 0 && out[n-1].Hit == hit {
			out[n-1].Text += text
			return
		}
		out = append(out, Part{Text: text, Hit: hit})
	}
	if start > 0 {
		add("…", false)
	}
	for i := start; i < end; {
		j := i + 1
		for j < end && marked[j] == marked[i] {
			j++
		}
		add(string(r[i:j]), marked[i])
		i = j
	}
	if more {
		add("…", false)
	}
	return out
}

// lowered is s in lower case, rune by rune: a place in it is the same place
// in s.
func lowered(s string) []rune {
	out := []rune(s)
	for i, c := range out {
		out[i] = unicode.ToLower(c)
	}
	return out
}

// runeIndex is the place of w, lowercased, in s in any case, counted in runes
// (-1: not there).
func runeIndex(s, w string) int { return indexRunes(lowered(s), w) }

func indexRunes(s []rune, w string) int {
	text := string(s)
	i := strings.Index(text, w)
	if i < 0 {
		return -1
	}
	return utf8.RuneCountInString(text[:i])
}
