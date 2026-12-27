package web

import (
	"regexp"
	"strings"
	"testing"
)

// The checks tables (open and dismissed) leave the Message column at least
// 160px of the 632px table (1440x900): their fixed columns win over the
// shared .table widths and add up to at most 472px; Level holds the 120px
// level tag with the panel's 24px edge, Action the button with it.
func TestChecktableMessageWidth(t *testing.T) {
	css := styleSheet(t)
	width := func(col string) float64 {
		t.Helper()
		return css.px(t, ".table.checktable th."+col, "width")
	}
	open := width("c-level") + width("c-quote") + width("c-where") + width("c-act")
	dismissed := width("c-level") + width("c-reason") + width("c-where") + width("c-act")
	if open > 472 || dismissed > 472 {
		t.Fatalf("fixed columns %gpx (open) and %gpx (dismissed) of 632px", open, dismissed)
	}
	if width("c-level") < 24+120 {
		t.Fatal("the level tag (120px) does not fit")
	}
	if width("c-act") < 16+96+24 {
		t.Fatal("the Dismiss button (96px) and its padding do not fit")
	}
}

// Section has room for "Steps to Reproduce", about 128px, where Message does
// not pay for it: without the Action column in its place, and else in a panel
// so wide that Message keeps the 318px it has in a window of 1440.
func TestChecktableSectionWidth(t *testing.T) {
	css := styleSheet(t)
	width := func(col string) float64 {
		t.Helper()
		return css.px(t, ".table.checktable th."+col, "width")
	}
	const name = 128
	bare := css.px(t, ".checktable.noact th.c-where", "width")
	if fixed := width("c-where") + width("c-act"); bare != fixed || bare < 16+name+24 {
		t.Errorf("Section has %gpx without Action, the two have %gpx", bare, fixed)
	}
	const wide, from = "@container (width >= 864px)", 864
	section := css.pxIn(t, wide, ".checktable:not(.noact) th.c-where", "width")
	if section < 16+name+16 {
		t.Errorf("Section has %gpx in a wide panel", section)
	}
	for _, col := range []string{"c-quote", "c-reason"} {
		if message := from - width("c-level") - width(col) - section - width("c-act"); message < 318 {
			t.Errorf("Message has %gpx beside %s where Section gets wider", message, col)
		}
	}
	// as specific as the narrower widths, so they stand after them
	css.after(t, "", ".checktable.noact th.c-where", ".table.checktable th.c-where")
	css.after(t, wide, ".checktable:not(.noact) th.c-where", ".table.checktable th.c-where")
	// beside the chat the rows are a grid, with one column less too
	narrow := css.below(t, ".checktable.noact tr:not([hidden])", "@container", 720)
	css.wantIn(t, narrow, ".checktable.noact tr:not([hidden])", "grid-template-columns: 104px minmax(0, 2fr) minmax(0, 3fr)")
}

// Who may dismiss neither an error nor a warning of a finding has no Action
// column in its checks, in the open and in the dismissed ones. For the others
// it stays, also in a row without a button.
func TestChecktableActionColumn(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.rules(t, styleRules, map[string]string{"check.sh": emptyScript})
	cell := regexp.MustCompile(`<t[dh][ >]`)
	check := func(tables int) {
		t.Helper()
		for user, columns := range map[string]int{"alice": 4, "bob": 4, "dora": 5} {
			panel := checksPanel(t, e.do(t, user, "GET", fpath, nil, nil).Body.String())
			parts := strings.Split(panel, `<table class="table checktable`)[1:]
			if len(parts) != tables {
				t.Fatalf("%s: %d tables, want %d\n%s", user, len(parts), tables, panel)
			}
			for _, tbl := range parts {
				if strings.HasPrefix(tbl, ` noact">`) != (columns == 4) || strings.Contains(tbl, ">Action<") != (columns == 5) {
					t.Errorf("%s: want %d columns: %s", user, columns, between(tbl, "", "</thead>"))
				}
				for _, row := range strings.Split(tbl, "<tr")[1:] {
					n := len(cell.FindAllString(row, -1))
					if m := regexp.MustCompile(`colspan="(\d)"`).FindStringSubmatch(row); m != nil {
						n = int(m[1][0] - '0')
					}
					if n != columns {
						t.Errorf("%s: a row of %d cells under %d heads: %s", user, n, columns, row)
					}
				}
			}
		}
	}
	check(1)
	if err := e.srv.Store.DismissWhy("acme", fdir, "title-word", "title", "injection", "the client's term", wDora); err != nil {
		t.Fatal(err)
	}
	check(2)
}
