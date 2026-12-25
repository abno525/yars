package index

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// withEngs is an index over a data folder that holds es and no finding.
func withEngs(t *testing.T, es ...store.Engagement) (*Index, *store.Store) {
	t.Helper()
	r, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(filepath.Join(t.TempDir(), "yars.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	s := store.New(r, config.Default(), d)
	for _, e := range es {
		if e.Name == "" {
			e.Name = e.ID
		}
		if err := s.CreateEngagement(e, alice); err != nil {
			t.Fatal(err)
		}
	}
	return New(s, r), s
}

// push commits finding files (by folder) past the store, as the git server
// takes them.
func push(t *testing.T, s *store.Store, eng string, files map[string]string) {
	t.Helper()
	er, err := s.EngRepo(eng)
	if err != nil {
		t.Fatal(err)
	}
	var rels []string
	for dir, text := range files {
		rel := filepath.Join("findings", dir, "finding.md")
		if err := os.MkdirAll(filepath.Join(er.Dir, "findings", dir), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(er.Dir, rel), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		rels = append(rels, rel)
	}
	if err := er.Commit(rels, "pushed", alice); err != nil {
		t.Fatal(err)
	}
	s.Invalidate(eng)
}

// file is a finding file: its ID, its title, more front matter (whole lines)
// and what follows.
func file(id, title, meta, body string) string {
	return "---\nid: " + id + "\ntitle: " + title + "\n" + meta + "---\n" + body
}

// hits is what a search for q finds, in order: "eng/title,…".
func hits(t *testing.T, ix *Index, q, eng string, visible store.Sight) string {
	t.Helper()
	rows, err := ix.Search(Words(q), eng, visible)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range rows {
		out = append(out, r.EngID+"/"+r.Title)
	}
	return strings.Join(out, ",")
}

// The words of a search: lowercased, each once, in the order typed; words in
// quotes stay together, with one space between them.
func TestWords(t *testing.T) {
	for in, want := range map[string][]string{
		"Click  FRAME":       {"click", "frame"},
		`"two  words" x`:     {"two words", "x"},
		"\"two\n\twords\" x": {"two words", "x"},
		`a "open phrase`:     {"a", "open phrase"},
		`""`:                 nil,
		`" "`:                nil,
		"":                   nil,
		" \t ":               nil,
		"sql SQL":            {"sql"},
		`sql "SQL"`:          {"sql"},
		`pre"in side"post`:   {"pre", "in side", "post"},
		"ÄÖ Ω":               {"äö", "ω"},
	} {
		if got := Words(in); !slices.Equal(got, want) {
			t.Errorf("Words(%q) = %q, want %q", in, got, want)
		}
	}
}

// Every text a finding's page shows is searched.
func TestSearchText(t *testing.T) {
	ix, s := withEngs(t, store.Engagement{ID: "acme"})
	const vec = "cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\n"
	push(t, s, "acme", map[string]string{
		"F-001-a": file("F-001", "A", "", "\n## Impact\n\nan zqsection here\n"),
		"F-002-b": file("F-002", "B", "", "\n## Own heading\n\nzqown\n"), // not in config.yaml
		"F-003-c": file("F-003", "C", "details:\n    Location: the zqdetail\n", "\n## Impact\n"),
		"F-004-d": file("F-004", "D", "assets:\n    - host: zqhost.example\n      url: https://zqurl.example/go\n      note: zqnote\n", "\n## Impact\n"),
		"F-005-e": file("F-005", "E", vec+"cvss_reasons:\n    AC: zqreason\n", "\n## Impact\n"),
		"F-006-f": file("F-006", "F", vec+"severity: low\nseverity_reason: zqover\n", "\n## Impact\n"),
		"F-007-g": file("F-007", "Some zqtitle", "", "\n## Impact\n"),
		// no page shows these two: a severity's reason without a rating it
		// differs from, and text before the first heading
		"F-008-h": file("F-008", "H", "severity: low\nseverity_reason: zqstale\n", "\n## Impact\n"),
		"F-009-i": file("F-009", "I", "", "zqbefore\n\n## Impact\n"),
	})
	for q, want := range map[string]string{
		"zqsection": "acme/A",
		"zqown":     "acme/B",
		"zqdetail":  "acme/C",
		"zqhost":    "acme/D",
		"zqurl":     "acme/D",
		"zqnote":    "acme/D",
		"zqreason":  "acme/E",
		"zqover":    "acme/F",
		"zqtitle":   "acme/Some zqtitle",
		"F-003":     "acme/C",
		"zqstale":   "",
		"zqbefore":  "",
		"zqnone":    "",
		"":          "",
	} {
		if got := hits(t, ix, q, "", everywhere); got != want {
			t.Errorf("%q: %q, want %q", q, got, want)
		}
	}
}

// The CWE, OWASP and CVE IDs are searched as they are written, each on its
// own, by Search and by the findings list's box; so is text that is no ID.
func TestSearchReferences(t *testing.T) {
	ix, s := withEngs(t, store.Engagement{ID: "acme"})
	push(t, s, "acme", map[string]string{
		"F-001-a": file("F-001", "A", "references: [CWE-89, \"A03:2021\", CVE-2024-3094]\n", "\n## Impact\n"),
		"F-002-b": file("F-002", "B", "references: see zqref\n", "\n## Impact\n"),
		"F-003-c": file("F-003", "C", "", "\n## Impact\n"),
	})
	for q, want := range map[string]string{
		"cwe-89":            "acme/A",
		"a03:2021":          "acme/A",
		"CVE-2024-3094":     "acme/A",
		`"cwe-89 a03:2021"`: "", // two IDs are no phrase
		"zqref":             "acme/B",
		"cwe-79":            "",
	} {
		if got := hits(t, ix, q, "", everywhere); got != want {
			t.Errorf("Search %q: %q, want %q", q, got, want)
		}
	}
	rows, err := ix.Rows(Query{Visible: everywhere, Text: "cwe-89"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Title != "A" {
		t.Errorf("the findings list: %+v", rows)
	}
}

// Every word must be in the finding, wherever; words in quotes must stand
// together in one place.
func TestSearchEveryWord(t *testing.T) {
	ix, s := withEngs(t, store.Engagement{ID: "acme"})
	push(t, s, "acme", map[string]string{
		"F-001-a": file("F-001", "Login form", "", "\n## Description\n\nred two\nwords end\n\n## Impact\n\nstart Blue\n"),
		"F-002-b": file("F-002", "B", "", "\n## Description\n\nred\n"),
	})
	const a = "acme/Login form"
	for q, want := range map[string]string{
		"red":                a + ",acme/B",
		"red blue":           a,
		"blue red":           a,
		"red green":          "",
		"login blue":         a, // the title and a section
		"f-001 blue":         a,
		`"two words"`:        a, // over a line break
		`RED "Two  WORDS"`:   a,
		`"words two"`:        "",
		`"end start"`:        "", // the end of one section and the start of the next
		`"login form" "red"`: a,
		`"form red"`:         "",
	} {
		if got := hits(t, ix, q, "", everywhere); got != want {
			t.Errorf("%q: %q, want %q", q, got, want)
		}
	}
}

// A title that holds every word first, then the newest engagement (none
// without a start before one with it), then the engagement's ID and the
// finding's number.
func TestSearchOrder(t *testing.T) {
	ix, s := withEngs(t,
		store.Engagement{ID: "a-none"},
		store.Engagement{ID: "b-old", Start: "2025-03-01"},
		store.Engagement{ID: "d-mid", Start: "2026-01-05"},
		store.Engagement{ID: "c-mid", Start: "2026-01-05"},
		store.Engagement{ID: "e-new", Start: "2026-10-01"},
	)
	body := "\n## Impact\n\nzqone zqtwo\n"
	for _, e := range []string{"a-none", "d-mid", "c-mid", "e-new"} {
		push(t, s, e, map[string]string{"F-001-x": file("F-001", "X", "", body)})
	}
	push(t, s, "b-old", map[string]string{
		"F-10-t":  file("F-10", "Ten", "", body),
		"F-2-t":   file("F-2", "Two", "", body),
		"F-3-t":   file("F-3", "Zqtwo and zqone", "", "\n## Impact\n"),
		"F-001-t": file("F-001", "Only zqone", "", body),
	})
	want := "b-old/Zqtwo and zqone,e-new/X,c-mid/X,d-mid/X,b-old/Only zqone,b-old/Two,b-old/Ten,a-none/X"
	if got := hits(t, ix, "zqone zqtwo", "", everywhere); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

// Withdrawn findings are among the hits (the caller picks the states); a
// retest's copies are not, they start as the original's text. What is new in
// the retest is.
func TestSearchStates(t *testing.T) {
	ix, s := fixture(t)
	dora := config.User{Username: "dora", Role: "director"}
	refs, err := s.ListFindings("acme")
	if err != nil {
		t.Fatal(err)
	}
	var dirs []string
	for _, r := range refs {
		if err := s.UpdateSection("acme", r.Dir, "Impact", "zqstate", "", alice); err != nil {
			t.Fatal(err)
		}
		setStatus(t, s, "acme", r.F.Meta.ID, "complete") // only what was delivered is retested
		dirs = append(dirs, r.Dir)
	}
	if err := s.CreateRetest(store.Engagement{ID: "rt", Name: "RT"}, "acme", dirs[:2], "", dora); err != nil {
		t.Fatal(err)
	}
	copies, err := s.ListFindings("rt")
	if err != nil || len(copies) != 2 {
		t.Fatal(copies, err)
	}
	for _, r := range copies {
		if b, _ := r.F.Section("Impact"); !strings.Contains(b, "zqstate") {
			t.Fatalf("the copy of %s has no text: %q", r.F.Meta.ID, b)
		}
	}
	f, err := s.CreateFinding("rt", "D", alice)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateSection("rt", f.Dir, "Impact", "zqstate", "", alice); err != nil {
		t.Fatal(err)
	}
	setStatus(t, s, "acme", refs[2].F.Meta.ID, "withdrawn")
	if got := hits(t, ix, "zqstate", "", everywhere); got != "acme/A,acme/B,acme/C,rt/D" {
		t.Fatalf("got %q", got)
	}
	rows, _ := ix.Search(Words("zqstate"), "acme", everywhere)
	if r := byTitle(t, rows, "C"); r.Status != workflow.Withdrawn {
		t.Fatalf("status %q", r.Status)
	}
}

// Search honours a visible set (a user's teams) and one engagement.
func TestSearchVisible(t *testing.T) {
	ix, _ := fixture(t)
	for _, c := range []struct {
		eng     string
		visible store.Sight
		want    string
	}{
		{"", everywhere, "acme/A,other/Z"},
		{"acme", everywhere, "acme/A"},
		{"none", everywhere, ""},
		{"", store.SightOf("other"), "other/Z"},
		{"other", store.SightOf("other"), "other/Z"},
		{"acme", store.SightOf("other"), ""},
		{"", store.SightOf(), ""},
		{"acme", store.SightOf(), ""},
		{"", store.Sight{}, ""},
		{"acme", store.Sight{}, ""},
	} {
		if got := hits(t, ix, "f-001", c.eng, c.visible); got != c.want {
			t.Errorf("eng %q visible %v: %q, want %q", c.eng, c.visible, got, c.want)
		}
	}
}

// An edit is found at the next search and the text before it is not; chat
// and workflow changes keep the text without a reload; a push is found too.
func TestSearchFollowsChanges(t *testing.T) {
	ix, s := fixture(t)
	find := func(q, want string) {
		t.Helper()
		if got := hits(t, ix, q, "", everywhere); got != want {
			t.Fatalf("%q: %q, want %q", q, got, want)
		}
	}
	find("zqfirst", "")
	if err := s.UpdateSection("acme", "F-002-b", "Impact", "zqfirst", "", alice); err != nil {
		t.Fatal(err)
	}
	find("zqfirst", "acme/B")
	if err := s.UpdateSection("acme", "F-002-b", "Impact", "zqsecond", "", alice); err != nil {
		t.Fatal(err)
	}
	find("zqfirst", "")
	find("zqsecond", "acme/B")

	r0 := ix.rebuilds.Load()
	if _, err := s.PostChat("acme", "F-002-b", chat.Message{Text: "zqchat"}, uBob); err != nil {
		t.Fatal(err)
	}
	find("zqsecond", "acme/B")
	find("zqchat", "") // the chat is not searched
	if err := s.SetReviewers("acme", "F-002-b", []string{"bob"}, uAlice); err != nil {
		t.Fatal(err)
	}
	find("zqsecond", "acme/B")
	if err := s.Transition("acme", "F-002-b", workflow.Submit, "", uAlice); err != nil {
		t.Fatal(err)
	}
	find("zqsecond", "acme/B")
	if rows, _ := ix.Search(Words("zqsecond"), "", everywhere); rows[0].Status != "verification" || rows[0].OpenThreads != 1 {
		t.Fatalf("row %+v", rows[0])
	}
	if got := ix.rebuilds.Load() - r0; got != 0 {
		t.Fatalf("%d engagement reloads", got)
	}

	push(t, s, "acme", map[string]string{"F-009-ext": file("F-009", "Ext", "", "\n## Impact\n\nzqpushed\n")})
	find("zqpushed", "acme/Ext")
	find("zqsecond", "acme/B")
}

// Files as older versions and other editors wrote them are searched; one
// that does not parse hides none of the others.
func TestSearchOldFiles(t *testing.T) {
	ix, s := withEngs(t, store.Engagement{ID: "acme"})
	body := "\n## Impact\n\nzqold\ntext\n"
	push(t, s, "acme", map[string]string{
		"F-001-crlf":  strings.ReplaceAll(file("F-001", "CRLF", "", body), "\n", "\r\n"),
		"F-002-bom":   "\xef\xbb\xbf" + file("F-002", "BOM", "", body),
		"F-003-state": file("F-003", "State", "status: complete\nreviewers: [bob]\n", body),
		"F-004-bad":   "no front matter\n" + body,
		"F-005-yaml":  file("F-005", "[", "", body),
	})
	if got := hits(t, ix, `"zqold text"`, "", everywhere); got != "acme/CRLF,acme/BOM,acme/State" {
		t.Fatalf("got %q", got)
	}
}

// A search on a warm index starts no git process.
func TestSearchStartsNoGit(t *testing.T) {
	ix, _ := fixture(t)
	ix.Rows(Query{Visible: everywhere})
	var all, one string
	if n := spawns(func() { all, one = hits(t, ix, "f-001", "", everywhere), hits(t, ix, "f-001", "acme", everywhere) }); n != 0 {
		t.Fatalf("%d git processes", n)
	}
	if all != "acme/A,other/Z" || one != "acme/A" {
		t.Fatalf("hits %q and %q", all, one)
	}
}
