package index

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/abno525/yars/internal/finding"
)

// show is a hit as one line: its kind, its name and its text with the
// marked parts in brackets.
func show(h Hit) string {
	var b strings.Builder
	b.WriteString(h.Kind + "|" + h.Name + "|")
	for _, p := range h.Parts {
		if p.Hit {
			b.WriteString("[" + p.Text + "]")
		} else {
			b.WriteString(p.Text)
		}
	}
	return b.String()
}

// joined is the text of a hit.
func joined(h Hit) string {
	var b strings.Builder
	for _, p := range h.Parts {
		b.WriteString(p.Text)
	}
	return b.String()
}

// The first typed word that stands in the text decides the place: sections
// in the file's order, then details, assets and CVSS reasons. The title or
// the ID only when no word stands there.
func TestFindHit(t *testing.T) {
	r := Row{ID: "F-007", Title: "Open redirect", Meta: &finding.Meta{
		CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Severity: "low", SeverityReason: "lab host only",
		CVSSReasons: map[string]string{"AC": "shared race", "PR": "no login"},
		Details:     map[string]string{"Location": "the /go page", "Cause": "shared cause"},
		Assets:      []finding.Asset{{Host: "app.example", Note: "shared note"}, {Host: "b.example", URL: "https://b.example/go", Note: "old"}},
	}}
	secs := []finding.Section{
		{Name: "Description", Body: "\n\n"},
		{Name: "Impact", Body: "\nA *phisher* sends\nthe link.\n\n"},
		{Name: "Remediation", Body: "\nSee the link, then the shared host.\n"},
	}
	for _, c := range []struct{ q, want string }{
		{"link", "section|Impact|A phisher sends the [link]."},                  // file order
		{"shared", "section|Remediation|See the link, then the [shared] host."}, // before details, assets, reasons
		{"cause", "details||shared [cause]"},                                    // sections hold it not
		{"note shared", "assets||app.example · [shared] [note]"},                // the first word, not the second
		{"b.example", "assets||[b.example] · https://[b.example]/go · old"},     // an asset's texts
		{"race", "cvss||shared [race]"},                                         // a metric's reason
		{"lab", "cvss||[lab] host only"},                                        // an override's reason
		{"redirect phisher", "section|Impact|A [phisher] sends the link."},      // the first word only in the title
		{"redirect open", "title||[Open] [redirect]"},                           // only in the title
		{"f-007", "title||[F-007]"},                                             // only in the ID
		{"f-007 redirect", "title||Open [redirect]"},                            // the title before the ID
		{`"sends the link"`, "section|Impact|A phisher [sends the link]."},      // over a line break
		{"PHISH send ends", "section|Impact|A [phish]er [sends] the link."},     // parts of words, two that overlap
		{"gone", "section|Impact|A phisher sends the link."},                    // the file changed: the first section with text
		{"gone link", "section|Impact|A phisher sends the [link]."},             // the next word decides
		{`"link check"`, "section|Impact|A phisher sends the link."},            // no phrase over two sections
		{"", "section|Impact|A phisher sends the link."},                        // no words
	} {
		if got := show(FindHit(r, secs, Words(c.q))); got != c.want {
			t.Errorf("%q: %s, want %s", c.q, got, c.want)
		}
	}
	// no sections at all: the title, and nothing at all is no failure
	if got := show(FindHit(r, nil, Words("gone"))); got != "title||Open redirect" {
		t.Errorf("no sections: %s", got)
	}
	if got := show(FindHit(Row{Title: "T"}, nil, Words("x"))); got != "title||T" {
		t.Errorf("no metadata: %s", got)
	}
	if got := show(FindHit(Row{}, nil, nil)); got != "title||" {
		t.Errorf("nothing: %s", got)
	}
}

// An ID is a place of its own, after the assets and before the CVSS reasons.
func TestFindHitReferences(t *testing.T) {
	r := Row{ID: "F-001", Title: "T", Meta: &finding.Meta{
		CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", CVSSReasons: map[string]string{"AC": "as CWE-89 and CWE-79 say"},
		Assets: []finding.Asset{{Host: "app.example", Note: "hit by CVE-2024-3094"}}, References: finding.NewReferences("CWE-89", "CVE-2024-3094"),
	}}
	for q, want := range map[string]string{
		"cwe-89":        "refs||[CWE-89]",
		"cve-2024-3094": "assets||app.example · hit by [CVE-2024-3094]",
		"cwe-79":        "cvss||as CWE-89 and [CWE-79] say",
	} {
		if got := show(FindHit(r, nil, Words(q))); got != want {
			t.Errorf("%q: %s, want %s", q, got, want)
		}
	}
}

// A stale severity reason is not searched, so it is no hit either.
func TestFindHitStaleReason(t *testing.T) {
	r := Row{Title: "T", Meta: &finding.Meta{Severity: "low", SeverityReason: "lab"}}
	if got := show(FindHit(r, nil, Words("lab"))); got != "title||T" {
		t.Errorf("got %s", got)
	}
}

// The text shown is plain, and as it was typed otherwise: the page escapes
// it.
func TestFindHitPlainText(t *testing.T) {
	for _, c := range []struct{ body, q, want string }{
		{"<script>alert(1)</script> x", "script", "<[script]>alert(1)</[script]> x"},
		{"İstanbul Ärger", "ärger", "İstanbul [Ärger]"},
		{strings.Repeat("İ", 30) + " Ärger İ", "ärger", "…[Ärger] İ"},
		// the raw text does not hold the phrase: the start of the section
		{"**two** words", `"two words"`, "[two words]"},
		// the word goes with the code fence
		{"Run this:\n\n```http\nGET / HTTP\n```\n", "GET", "Run this: [GET] / HTTP"},
		{"Run this:\n\n```powershell\nls\n```\n", "powershell ls", "Run this: [ls]"},
	} {
		got := show(FindHit(Row{Title: "T", Meta: &finding.Meta{}}, []finding.Section{{Name: "S", Body: c.body}}, Words(c.q)))
		if got != "section|S|"+c.want {
			t.Errorf("%q in %q: %s, want %s", c.q, c.body, got, c.want)
		}
	}
}

// The lines around a hit, flattened alone, give the excerpt the whole
// section gives.
func TestPlainNear(t *testing.T) {
	lines := []string{
		"The *first* line of the section is long enough to be cut before its end, and the rest of it goes on and on.",
		"", "> quoted `code` here", "## Heading", "```http", "GET /path HTTP/1.1", "```", "- **one** point", "x", "", "y",
		"Ünïcödé **bold** text with a <tag> and a_b_c, then more words that fill the line up to its very end.", "last",
	}
	for _, order := range [][]int{{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}, {12, 8, 10, 4, 5, 6, 11, 0, 1, 7, 3, 2}, {1, 9, 4, 6, 5, 5, 2, 8, 0},
		{11, 0, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5}, {11, 12, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5}} {
		var ls []string
		for _, i := range order {
			ls = append(ls, lines[i])
		}
		md := strings.Join(ls, "\n")
		low := folded(md)
		for _, w := range []string{"first", "long", "end, and", "quoted", "code", "here", "heading", "http", "http/1.1", "one", "point", "x", "y",
			"ünïcödé", "<tag>", "a_b_c", "end.", "last", "x y", "here heading", "on.", "```", "```http get", "end. the", "very end. last", "on. - **one"} {
			if !strings.Contains(low, w) && strings.Contains(w, " ") {
				continue // a phrase of two lines that are apart in this order
			}
			whole := Plain(md)
			words := []string{w, "the", "more words that fill the line up to its very end. last"}
			want := show(Hit{Parts: cut(whole, max(runeIndex(whole, w), 0), words)})
			text, pos := plainNear(md, low, w, words)
			if got := show(Hit{Parts: cut(text, pos, words)}); got != want {
				t.Errorf("%q in %v: %s, want %s", w, order, got, want)
			}
		}
	}
	// far from the hit nothing is read, also when the word is the language of
	// code fences first: the next place counts, or the start without one
	long := strings.Repeat(strings.Repeat("word ", 50)+"\n", 50)
	fence := "```here\nx\n```\n"
	for _, c := range []struct{ name, md, want string }{
		{"once", long + "here\n" + long, "…word word word word [here] word"},
		{"after a fence", fence + long + fence + "Then here.\n" + long, "…word word word x Then [here]. word"},
		{"fences only", "Start\n" + fence + long + fence, "Start x word"},
	} {
		words := []string{"here"}
		text, pos := plainNear(c.md, folded(c.md), "here", words)
		if got := show(Hit{Parts: cut(text, pos, words)}); len(text) > 1000 || !strings.HasPrefix(got, "||"+c.want) {
			t.Errorf("%s: %d bytes read: %s, want %s", c.name, len(text), got, c.want)
		}
	}
}

// The cut starts at most 24 characters before the word, at the beginning of
// a word, and holds at most 160 with its ellipses.
func TestFindHitCut(t *testing.T) {
	find := func(body, q string) Hit {
		return FindHit(Row{Title: "T", Meta: &finding.Meta{}}, []finding.Section{{Name: "S", Body: body}}, Words(q))
	}
	tail := strings.Repeat(" more text", 40)
	for _, c := range []struct{ name, body, q, want string }{
		{"short", "some short text", "short", "some [short] text"},
		{"24 before", "123456789 123456789 123 here", "here", "123456789 123456789 123 [here]"},
		{"25 before", "123456789 123456789 1234 here", "here", "…123456789 1234 [here]"},
		{"a word begins there", "x 123456789 123456789 123 here", "here", "…123456789 123456789 123 [here]"},
		{"one long word before", "see " + strings.Repeat("a", 40) + " here", "here", "…[here]"},
		{"inside a long word", "see https://app.example/account/settings/frame", "frame", "…xample/account/settings/[frame]"},
		{"a list dash in front", "A line of text about something.\n- affects every tenant", "tenant", "…affects every [tenant]"},
		{"a list dash further on", "A line of text.\n- one\n- affects every tenant", "tenant", "…one - affects every [tenant]"},
		{"a dash that is typed", "A line of text that is long enough.\n- affects every tenant", `"- affects"`, "…that is long enough. [- affects] every tenant"},
		{"a dash at the text's start", "- affects every tenant", "tenant", "- affects every [tenant]"},
	} {
		if got := show(find(c.body, c.q)); got != "section|S|"+c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	exact := "here " + strings.Repeat("x", 155)
	if got := joined(find(exact, "here")); got != exact {
		t.Errorf("a text of 160 is cut: %s", got)
	}
	for _, body := range []string{"here" + tail, strings.Repeat("ä", 10) + " some words go before this here" + tail, exact + "x"} {
		h := find(body, "here")
		got := joined(h)
		n := utf8.RuneCountInString(got)
		if n > 160 || n < 155 || !strings.HasSuffix(got, "…") || strings.HasSuffix(got, " …") {
			t.Errorf("%d characters: %s", n, got)
		}
		if strings.HasPrefix(got, "…") != !strings.HasPrefix(body, strings.TrimSuffix(got, "…")) {
			t.Errorf("the front: %s", got)
		}
		if before, _, _ := strings.Cut(strings.TrimPrefix(got, "…"), "here"); utf8.RuneCountInString(before) > 24 {
			t.Errorf("%q stands before the word", before)
		}
	}
	// a phrase longer than the cut is marked up to its end
	long := strings.TrimSpace(strings.Repeat("phrase ", 28))
	if h := find("the "+long+tail, `"`+long+`"`); len(h.Parts) != 3 || h.Parts[0].Text != "the " || !h.Parts[1].Hit || h.Parts[2].Text != "…" {
		t.Errorf("a long phrase: %+v", h.Parts)
	}
}
