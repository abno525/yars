package web

import (
	"regexp"
	"strconv"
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
		".cvss-seg { justify-self: start; max-width: 100%; }", ".cvss-seg > label { min-width: 0; }")
}
