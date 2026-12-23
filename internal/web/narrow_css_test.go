package web

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Beside the 560px chat the CVSS panel and the assets table are 567px and
// 615px wide in a window of 1280. A row of the calculator goes on two lines
// as soon as its name, four buttons and flag do not fit on one, and the
// assets' Host and Note give way to URL. The widths on the screen are
// checked in a browser.
func TestCVSSAndAssetsFitBesideTheChat(t *testing.T) {
	css := stylesheet(t)
	// find gives where the rule starts and its numbers
	find := func(what, re string) (int, []int) {
		t.Helper()
		m := regexp.MustCompile(`(?m)` + re).FindStringSubmatchIndex(css)
		if m == nil {
			t.Fatalf("no rule for %s", what)
		}
		var ns []int
		for i := 2; i < len(m); i += 2 {
			n, _ := strconv.Atoi(css[m[i]:m[i+1]])
			ns = append(ns, n)
		}
		return m[0], ns
	}

	_, seg := find("a button of the calculator", `^\.seg\.cvss-seg > label > span \{ --seg-w: (\d+)px;`)
	_, ns := find("the flag", `^\.ns \{ width: (\d+)px;`)
	rowAt, row := find("a row of the calculator", `^\.mrow \{ [^}]*grid-template-columns: minmax\((\d+)px, \d+px\) minmax\((\d+)px, 1fr\) (\d+)px; gap: (\d+)px;`)
	name, track, flag, gap := row[0], row[1], row[2], row[3]
	if track < 4*seg[0]+2 {
		t.Errorf("four buttons of %dpx in %dpx", seg[0], track)
	}
	if flag != ns[0] {
		t.Errorf("the flag is %dpx wide, its column %dpx", ns[0], flag)
	}
	narrowAt, at := find("a row in a narrow panel", `^@container \(width < (\d+)px\) \{\n  \.mrow \{`)
	if want := name + track + flag + 2*gap; at[0] != want {
		t.Errorf("a row takes two lines below %dpx, one line needs %dpx", at[0], want)
	}

	width := func(col string) (int, int) {
		t.Helper()
		i, n := find(col, `^\.atable th\.`+col+` \{ width: (\d+)px; \}`)
		return i, n[0]
	}
	hostAt, host := width("c-host")
	_, port := width("c-port")
	noteAt, note := width("c-note")
	_, x := width("c-x")
	tableAt, table := find("the assets in a narrow panel", `^@container \(width < (\d+)px\) \{ \.atable th\.c-host, \.atable th\.c-note \{ width: (\d+)%; \} \}`)
	if table[0] < host+port+note+x {
		t.Errorf("the assets keep their widths down to %dpx, the fixed columns take %dpx", table[0], host+port+note+x)
	}
	if url := 615 - 2*615*table[1]/100 - port - x; url < 120 {
		t.Errorf("URL gets %dpx of 615px", url)
	}

	// of two rules as specific the later one counts
	if narrowAt < rowAt || tableAt < hostAt || tableAt < noteAt {
		t.Error("a rule of a narrow panel stands before the one it changes")
	}
	wantAll(t, "style.css", css, ".metrics { padding: 4px 24px 8px; container-type: inline-size; }", "#assets { container-type: inline-size; }",
		".cvss-seg { justify-self: start; max-width: 100%; }", ".cvss-seg > label { min-width: 0; }",
		// the name and the flag on the first line, the buttons over the whole second one
		"  .mrow { padding: 8px 0; grid-template-columns: minmax(0, 1fr) 88px; gap: 6px 16px; }\n"+
			"  .mrow > :nth-child(2) { grid-row: 2; grid-column: 1 / -1; }\n}")
}

// The attachments beside the chat: the fixed columns take 416px of a panel that
// is 376px wide in the narrowest window (1024), which left the name nothing.
// They get narrower, the type goes last (the name ends in it), and a long name
// takes two lines. The widths on the screen are checked in a browser.
func TestAttachmentsFitBesideTheChat(t *testing.T) {
	css := stylesheet(t)
	narrow := regexp.MustCompile(`(?m)^@container \(width < (\d+)px\) \{\n` +
		`  \.atttable th\.c-kind \{ width: (\d+)px; \}\n` +
		`  \.atttable th\.c-size \{ width: (\d+)px; \}\n` +
		`  \.atttable th\.c-act \{ width: (\d+)px; \}\n` +
		`  \.atttable \.acts \.w96 \{ width: (\d+)px; \}\n` +
		`  \.atttable \.acts \.btn \{ padding: 0 4px; \}\n` +
		`  \.atttable th:not\(:first-child\), \.atttable td:not\(:first-child\) \{ padding-left: (\d+)px; padding-right: \d+px; \}\n`).FindStringSubmatchIndex(css)
	least := regexp.MustCompile(`(?m)^@container \(width < (\d+)px\) \{ \.atttable th:nth-child\(2\), \.atttable td:nth-child\(2\) \{ display: none; \} \}`).FindStringSubmatchIndex(css)
	if narrow == nil || least == nil {
		t.Fatal("no rules for the attachments in a narrow panel")
	}
	num := func(m []int, i int) int {
		n, _ := strconv.Atoi(css[m[2*i]:m[2*i+1]])
		return n
	}
	at, kind, size, act, slot := num(narrow, 1), num(narrow, 2), num(narrow, 3), num(narrow, 4), num(narrow, 5)
	if act < 2*slot+8+2*num(narrow, 6) {
		t.Errorf("two buttons of %dpx in %dpx", slot, act)
	}
	if name := at - 416; name < 200 {
		t.Errorf("the columns keep their widths down to %dpx, where the name has %dpx", at, name)
	}
	if name := num(least, 1) - kind - size - act; name < 100 {
		t.Errorf("the type stays down to %dpx, where the name has %dpx", num(least, 1), name)
	}
	if name := 374 - size - act; name < 100 {
		t.Errorf("the name has %dpx in the narrowest window", name)
	}
	// of two rules as specific the later one counts
	if wide := strings.Index(css, ".atttable th.c-act { width: 224px; }"); wide < 0 || wide > narrow[0] || narrow[0] > least[0] {
		t.Error("a rule of a narrow panel stands before the one it changes")
	}
	wantAll(t, "style.css", css, "#attachments { container-type: inline-size; }",
		"  .atttable .clip { white-space: normal; word-break: break-all; display: -webkit-box; -webkit-box-orient: vertical; -webkit-line-clamp: 2; }\n}")
}

// narrowRules gives the rules between the braces of the @container or @media
// rule that holds the line first, and where they start.
func narrowRules(t *testing.T, css, query, first string) (string, int) {
	t.Helper()
	at := strings.Index(css, query+" {\n  "+first)
	if at < 0 {
		t.Fatalf("no %s with %s", query, first)
	}
	return css[at : at+strings.Index(css[at:], "\n}")], at
}

// afterAll checks that a narrow rule stands after each rule it changes: of two
// as specific the later one counts.
func afterAll(t *testing.T, css string, at int, wide ...string) {
	t.Helper()
	for _, w := range wide {
		if i := strings.Index(css, "\n"+w); i < 0 || i > at {
			t.Errorf("a narrow rule stands before %s", w)
		}
	}
}

// The top bar of a director has five tabs. In a window narrower than it, Search
// lay under the name and Admin under Go to. Its fixed parts get narrower, the
// tabs keep their room and the name gives way. The widths on the screen are
// checked in a browser.
func TestTopBarFitsTheNarrowestWindow(t *testing.T) {
	css := stylesheet(t)
	b, at := narrowRules(t, css, "@media (width < 1248px)", ".engpick")
	wantAll(t, "the narrow bar", b, ".engpick, .engpick select { width: 168px; }", ".nav { flex: 1 0 auto; }", ".nav a { padding: 0 8px; }",
		".who { flex: 0 1 auto; min-width: 0; }", ".goto { width: 64px; padding: 0; justify-content: center; }", ".goto kbd { display: none; }")
	afterAll(t, css, at, ".engpick {", ".engpick select {", ".nav {", ".nav a { padding: 0 12px; }", ".who {", ".goto {", ".goto kbd {")
}

// Beside the chat in a window of 1280 every message of the checks read
// "explain the no…", and in one of 1024 there was none. It has a line of its
// own, and its full text stays in the title. A row that is hidden stays so. The
// head's name is not squeezed out by its three slots. The widths on the screen
// are checked in a browser.
func TestChecksFitBesideTheChat(t *testing.T) {
	css := stylesheet(t)
	wantAll(t, "style.css", css, ".panel.checks { container-type: inline-size; }")
	b, at := narrowRules(t, css, "@container (width < 720px)", ".strip > .panelhead .w96")
	wantAll(t, "the narrow checks", b,
		".strip > .panelhead .w152, .strip > .panelhead .checkstate { width: 104px; }",
		".checktable tr:not([hidden]) { display: grid; grid-template-columns: 104px minmax(0, 2fr) minmax(0, 3fr) 96px;",
		".checktable td:nth-child(2) { grid-area: 2 / 1 / 3 / -1; height: auto;", "-webkit-line-clamp: 2; white-space: normal;",
		".checktable td[colspan] { grid-column: 1 / -1; }")
	if strings.Contains(b, ".checktable tr {") {
		t.Error("a narrow rule shows the hidden rows of Dismiss")
	}
	afterAll(t, css, at, ".checktable td {", ".table.checktable th.c-act {", ".checktable .dismissform {", ".checkstate {", ".w96 {")
	b, at = narrowRules(t, css, "@container (width < 600px)", ".panel.checks.strip > .panelhead")
	wantAll(t, "the narrowest checks", b, "{ height: 94px; flex-wrap: wrap; align-content: center; gap: 8px; }", ".panel.checks.strip > .checkbody { max-height: 264px; }",
		".steprow { grid-template-columns: minmax(0, 1fr) 64px minmax(0, 1fr) 72px;")
	afterAll(t, css, at, ".panel.checks.strip > .panelhead {", ".panel.checks.strip > .checkbody {", ".steprow {", ".stepstate.running progress {")
}

// The reasons of the CVSS panel had no width left in the narrowest window: one
// letter a line. Their columns go by share there, and the eight metrics stand
// in two rows, so no value is cut.
func TestCVSSReasonsFitBesideTheChat(t *testing.T) {
	css := stylesheet(t)
	b, at := narrowRules(t, css, "@container (width < 640px)", ".mgrid")
	wantAll(t, "the narrow reasons", b, ".mgrid { grid-template-columns: repeat(4, minmax(0, 1fr));", ".reasons-view tbody th { white-space: normal; }")
	share := 0
	for _, col := range []string{"c-metric", "c-chosen"} {
		m := regexp.MustCompile(`\.table\.reasons-view th\.` + col + ` \{ width: (\d+)%; \}`).FindStringSubmatch(b)
		if m == nil {
			t.Fatalf("no share for %s", col)
		}
		n, _ := strconv.Atoi(m[1])
		share += n
	}
	if share > 65 {
		t.Errorf("Metric and Chosen take %d%%", share)
	}
	afterAll(t, css, at, ".mgrid {", ".reasons-view th.c-metric {", ".reasons-view tbody th {", ".reasons-view td {")
}

// A section's head gives its name and its buttons their room first; the slot
// for who else edits takes the rest of its 216px, the same whoever is in it.
// Before, the name was cut in a window of 1280 and the buttons lay under the
// chat in one of 1024. The widths on the screen are checked in a browser.
func TestSectionHeadFitsBesideTheChat(t *testing.T) {
	css := stylesheet(t)
	wantAll(t, "style.css", css, "section[id^=s-] { container-type: inline-size; }",
		".sechead .panel-tools { flex: 1 0 auto; justify-content: flex-end; }",
		".sechead .slot.pres { flex: 0 1 216px; width: auto; contain: inline-size; }",
		"@container (width < 560px) {\n"+
			"  .sechead { height: 96px; flex-wrap: wrap; align-content: center; gap: 8px; }\n"+
			"  .sechead > :first-child { flex: 1 0 100%; }\n"+
			// CVSS 3.1 went on two lines there, and Affected assets was cut
			"  #cvss > .panelhead, #assets > .panelhead, #refs > .panelhead { height: 96px; flex-wrap: wrap; align-content: center; gap: 8px; }\n"+
			"  #cvss > .panelhead > *, #assets > .panelhead > *, #refs > .panelhead > * { flex: 1 0 100%; }\n"+
			"  #cvss > .panelhead > .panel-tools, #assets > .panelhead > .panel-tools, #refs > .panelhead > .panel-tools { justify-content: flex-end; }\n}",
		"#s-cvss { white-space: nowrap; }")
	// of two rules as specific the later one counts
	if strings.Index(css, ".panel-tools { display: flex;") > strings.Index(css, ".sechead .panel-tools {") ||
		strings.Index(css, "\n.panelhead {") > strings.Index(css, "  .sechead { height: 96px;") {
		t.Error("the rules of a section's head stand before the ones they change")
	}

	e := setup(t)
	for _, p := range []string{fpath, "/e/acme/f/" + fdir + "/s/Impact/edit"} {
		b := e.do(t, "alice", "GET", p, nil, nil).Body.String()
		if !strings.Contains(between(b, ` id="s-impact"`, "</h2>"), `<div class="panelhead sechead">`) {
			t.Errorf("%s: a section without the rules of its head", p)
		}
	}
}

// In the narrowest window (1024) the panel beside the chat is 376px wide, 326
// inside its border and padding. The calculator's head and footer are wider on
// one line: each takes two there, so All reasons is not under the chat and
// Clear vector not outside the window. The widths on the screen are checked in
// a browser.
func TestCVSSEditorFitsTheNarrowestWindow(t *testing.T) {
	css := stylesheet(t)
	m := regexp.MustCompile(`(?m)^@container \(width < (\d+)px\) \{\n  \.panel\.cvss\.editing \.panelhead \{`).FindStringSubmatchIndex(css)
	if m == nil {
		t.Fatal("no rule for the head of a narrow panel")
	}
	at, _ := strconv.Atoi(css[m[2]:m[3]])
	const padding, inside = 2 * 24, 326
	// the title (about 75), the score, the rating and All reasons; the vector gives way
	if head := padding + 75 + 3*128 + 4*12; at < head {
		t.Errorf("the head takes two lines below %dpx, one line needs %dpx", at, head)
	}
	// Clear vector, Restore, Cancel and Save
	if foot := padding + 128 + 3*96 + 4*8; at < foot {
		t.Errorf("the footer takes two lines below %dpx, one line needs %dpx", at, foot)
	}
	if line := 3*96 + 2*8; line > inside {
		t.Errorf("the footer's second line needs %dpx of %dpx", line, inside)
	}
	wantAll(t, "style.css", css, ".panel.cvss { container-type: inline-size; }",
		"  .panel.cvss.editing .panelhead { height: 104px; display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); align-content: center; gap: 12px; }\n"+
			"  .scorehead { display: contents; }\n"+
			"  .scorehead .vector { grid-column: 2 / -1; }\n"+
			"  .scorehead .scorebox, .scorehead .tag, .scorehead .btn { width: 100%; padding: 0 4px; }\n"+
			"  .panel.cvss.editing .pfoot { flex-wrap: wrap; }\n"+
			"  .panel.cvss.editing .pstate { flex-basis: calc(100% - 144px); }\n}")
	// of two rules as specific the later one counts
	for _, wide := range []string{".panel.cvss.editing .panelhead { height: 72px; }", ".scorehead { display: flex;", ".scorehead .scorebox, .scorehead .tag { width: 128px;"} {
		if i := strings.Index(css, wide); i < 0 || i > m[0] {
			t.Errorf("the narrow panel's rules stand before %s", wide)
		}
	}
}
