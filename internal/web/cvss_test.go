package web

import (
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/testgit"
)

const fpath = "/e/acme/f/F-001-sql-injection"

func vecForm(over map[string]string) url.Values {
	f := url.Values{}
	for k, v := range map[string]string{"AV": "N", "AC": "H", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "N"} {
		f.Set(k, v)
	}
	for k, v := range over {
		if v == "" {
			f.Del(k)
		} else {
			f.Set(k, v)
		}
	}
	return f
}

// usualCIA gives C, I and A the usual value None, as the config.yaml of every
// data folder made by yars init of 1.0 has it.
func usualCIA(e *env) {
	c := e.srv.conf()
	c.CVSS.Standard = maps.Clone(c.CVSS.Standard)
	c.CVSS.Standard["C"], c.CVSS.Standard["I"], c.CVSS.Standard["A"] = "N", "N", "N"
	e.srv.Store.SetConfig(c)
}

func (e *env) meta(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.dir, "engagements", "acme", "findings", "F-001-sql-injection", "finding.md"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCVSSCalcLive(t *testing.T) {
	e := setup(t)
	rec := e.do(t, "alice", "POST", fpath+"/cvss/calc", vecForm(nil), nil)
	b := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(b, "7.4") || !strings.Contains(b, "high") || !strings.Contains(b, `name="reason_AC"`) {
		t.Fatalf("code %d body:\n%s", rec.Code, b)
	}
	if strings.Contains(b, `name="reason_AV"`) {
		t.Fatal("reason input shown for standard metric")
	}
}

// The calculator belongs to the editor: on a finding the user may not edit
// it is refused as the editor is, instead of drawing an editor that cannot
// save (backlog, M3).
func TestCVSSCalcLocked(t *testing.T) {
	e := setup(t)
	e.toComplete(t)
	for _, path := range []string{"/cvss/edit", "/cvss/calc"} {
		method := map[string]string{"/cvss/edit": "GET", "/cvss/calc": "POST"}[path]
		rec := e.do(t, "alice", method, fpath+path, vecForm(nil), nil)
		if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), `name="reason_AC"`) {
			t.Errorf("%s on a complete finding: %d", path, rec.Code)
		}
	}
}

func TestCVSSSave(t *testing.T) {
	e := setup(t)
	edit := e.do(t, "alice", "GET", fpath+"/cvss/edit", nil, nil)
	if !strings.Contains(edit.Body.String(), `name="base"`) {
		t.Fatal("editor has no base")
	}
	f := vecForm(map[string]string{"reason_AC": "race condition"})
	rec := e.do(t, "alice", "POST", fpath+"/cvss", f, nil)
	b := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(b, "7.4") || !strings.Contains(b, "race condition") {
		t.Fatalf("code %d body:\n%s", rec.Code, b)
	}
	m := e.meta(t)
	if !strings.Contains(m, "cvss: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N") || !strings.Contains(m, "AC: race condition") {
		t.Fatalf("file:\n%s", m)
	}
	if got := e.lastCommit(t); got != "alice|F-001: set CVSS 7.4" {
		t.Fatalf("commit %q", got)
	}
}

func TestCVSSSaveIncomplete(t *testing.T) {
	e := setup(t)
	before := e.lastCommit(t)
	rec := e.do(t, "alice", "POST", fpath+"/cvss", vecForm(map[string]string{"A": ""}), nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `name="AV"`) {
		t.Fatalf("code %d body:\n%s", rec.Code, rec.Body.String())
	}
	if e.lastCommit(t) != before {
		t.Fatal("commit made")
	}
}

func TestCVSSConflict(t *testing.T) {
	e := setup(t)
	f := vecForm(map[string]string{"reason_AC": "bob reason", "base": "0000000000000000"})
	rec := e.do(t, "bob", "POST", fpath+"/cvss", f, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "bob reason") {
		t.Fatalf("code %d body:\n%s", rec.Code, rec.Body.String())
	}
}

func TestCVSSMissingReasonWarns(t *testing.T) {
	e := setup(t)
	rec := e.do(t, "alice", "POST", fpath+"/cvss", vecForm(nil), nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "reason missing") {
		t.Fatalf("code %d body:\n%s", rec.Code, rec.Body.String())
	}
}

func TestCVSSPaste(t *testing.T) {
	e := setup(t)
	rec := e.do(t, "alice", "POST", fpath+"/cvss/calc", url.Values{"paste": {"cvss:3.1/av:n/ac:l/pr:n/ui:n/s:u/c:h/i:h/a:h"}}, nil)
	b := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(b, "9.8") || !strings.Contains(b, `name="C" value="H" checked`) {
		t.Fatalf("code %d body:\n%s", rec.Code, b)
	}
	rec = e.do(t, "alice", "POST", fpath+"/cvss/calc", url.Values{"paste": {"junk"}}, nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "prefix") {
		t.Fatalf("code %d body:\n%s", rec.Code, rec.Body.String())
	}
}

// A pasted CVSS:3.0 vector is taken as the 3.1 vector of the same metrics,
// and the editor says so; a 3.1 paste says nothing.
func TestCVSSPaste30IsSaid(t *testing.T) {
	e := setup(t)
	said := footSays(said30)
	b := e.do(t, "alice", "POST", fpath+"/cvss/calc", url.Values{"paste": {"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}, nil).Body.String()
	if !strings.Contains(b, "9.8") || !strings.Contains(b, `title="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"`) {
		t.Fatalf("the 3.0 vector was not taken:\n%s", b)
	}
	if !strings.Contains(b, said) {
		t.Fatalf("the editor does not say the vector is rewritten:\n%s", between(b, `<div class="panelhead">`, `<div class="metrics flush">`))
	}
	b = e.do(t, "alice", "POST", fpath+"/cvss/calc", url.Values{"paste": {"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}, nil).Body.String()
	if strings.Contains(b, "stored as") || strings.Contains(b, "data-pstate title=") {
		t.Fatalf("a 3.1 paste is commented:\n%s", between(b, `<div class="panelhead">`, `<div class="metrics flush">`))
	}
}

// Save takes the paste field too, without Apply: the panel that answers a
// saved CVSS:3.0 paste says the vector is stored as 3.1; a 3.1 paste says
// nothing.
func TestCVSSPaste30SavedIsSaid(t *testing.T) {
	e := setup(t)
	const said = `<p class="error">CVSS:3.0 vector, stored as CVSS:3.1</p>`
	rec := e.do(t, "alice", "POST", fpath+"/cvss", url.Values{"paste": {"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}, nil)
	b := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(e.meta(t), "cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") {
		t.Fatalf("the 3.0 vector was not saved: code %d\n%s", rec.Code, e.meta(t))
	}
	if !strings.Contains(b, said) {
		t.Fatalf("the panel does not say the vector is rewritten:\n%s", b)
	}
	rec = e.do(t, "alice", "POST", fpath+"/cvss", url.Values{"paste": {"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:H"}}, nil)
	if b = rec.Body.String(); rec.Code != 200 || !strings.Contains(e.meta(t), "/C:L/I:H/A:H") || strings.Contains(b, "stored as") {
		t.Fatalf("a saved 3.1 paste: code %d\n%s", rec.Code, b)
	}
	// a clear writes no vector: nothing is said
	rec = e.do(t, "alice", "POST", fpath+"/cvss", url.Values{"action": {"clear"}, "paste": {"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}, nil)
	if b = rec.Body.String(); rec.Code != 200 || strings.Contains(e.meta(t), "cvss: CVSS") || strings.Contains(b, "stored as") {
		t.Fatalf("a clear with a 3.0 paste: code %d\n%s", rec.Code, b)
	}
}

// Save takes the paste field, so a paste it cannot read (temporal metrics,
// a 4.0 vector, no prefix) is refused with 400 and the editor's message,
// and nothing is written: not the metrics' vector, and not nothing in
// silence (before: the metrics' vector was saved, on a finding without one
// the team's standards, or the editor closed and the paste was lost).
// Clear vector still clears.
func TestCVSSSaveUnreadablePaste(t *testing.T) {
	e := setup(t)
	pastes := []string{"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:C", vec40a, "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
	for _, stored := range []string{"", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"} {
		if stored != "" {
			if err := e.srv.Store.UpdateCVSS("acme", fdir, stored, nil, "", e.authorOf(wAlice)); err != nil {
				t.Fatal(err)
			}
		}
		for _, p := range pastes {
			f := e.opened(t, "alice", "/cvss/edit")
			f.Set("paste", p)
			before, meta := e.commits(t), e.meta(t)
			said := "Pasted vector: "
			if p == vec40a {
				said = pasteOther
			}
			rec := e.do(t, "alice", "POST", fpath+"/cvss", f, nil)
			b := rec.Body.String()
			if rec.Code != http.StatusBadRequest || !strings.Contains(b, `<span class="pstate error" data-pstate title="`+said) || !strings.Contains(b, `class="panel editing cvss"`) {
				t.Fatalf("stored %q, paste %q: %d\n%s", stored, p, rec.Code, b)
			}
			// to be corrected in its box
			if got := editorForm(b).Get("paste"); got != p {
				t.Fatalf("stored %q, paste %q: the box holds %q", stored, p, got)
			}
			if e.commits(t) != before || e.meta(t) != meta {
				t.Fatalf("stored %q, paste %q wrote:\n%s", stored, p, e.meta(t))
			}
		}
	}
	f := e.opened(t, "alice", "/cvss/edit")
	f.Set("paste", pastes[0])
	f.Set("action", "clear")
	if rec := e.do(t, "alice", "POST", fpath+"/cvss", f, nil); rec.Code != 200 || strings.Contains(e.meta(t), "cvss: CVSS") {
		t.Fatalf("a clear with a paste: %d\n%s", rec.Code, e.meta(t))
	}
}

// A pasted vector that cannot be read stays in its box, marked, for one letter
// to be corrected. The box counts: every pick says again what is wrong, and
// Save waits until it is right or empty. The message is in the foot, so no row
// moves for it, and goes before the count of missing reasons there.
func TestCVSSRefusedPasteStays(t *testing.T) {
	e := setup(t)
	e.rated(t)
	const typo, right = "CVSS:3.1/AV:N/AC:X/PR:N/UI:N/S:U/C:H/I:H/A:N", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
	const says = `<span class="pstate error" data-pstate title="Pasted vector: invalid value X for AC`
	box := func(value string) string {
		return ` aria-label="Paste vector" value="` + value + `" aria-invalid="true" data-dirty data-enter`
	}
	rows := func(b string) string { return between(b, `<div class="panelhead">`, `<div class="metrics flush">`) }

	open := e.do(t, "alice", "GET", fshort+"/cvss/edit", nil, hxReq).Body.String()
	b := e.calc(t, with(editorForm(open), "paste", typo))
	wantAll(t, "Apply", b, box(typo), says)
	if strings.Contains(rows(b), "error") || strings.Contains(open, "data-dirty") {
		t.Errorf("above the metrics:\n%s", rows(b))
	}
	b = e.calc(t, with(editorForm(b), "PR", "L"))
	wantAll(t, "a pick after it", b, box(typo), says)
	if strings.Contains(b, "missing</span>") {
		t.Error("the foot counts reasons beside the message")
	}
	before := e.commits(t)
	if rec := e.saveCVSS(t, "alice", editorForm(b)); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), box(typo)) || e.commits(t) != before {
		t.Errorf("Save: %d, %d commits", rec.Code, e.commits(t)-before)
	}

	fixed := e.calc(t, with(editorForm(b), "paste", right))
	if editorForm(fixed).Get("paste") != "" || strings.Contains(fixed, says) || !strings.Contains(fixed, `title="`+right+`"`) {
		t.Errorf("corrected:\n%s", fixed)
	}
	e.saved(t, "emptied", with(editorForm(b), "paste", " "), "set CVSS "+scoreOf(t, strings.Replace(vec98, "PR:N", "PR:L", 1)))
}

func TestFindingForeignCVSS(t *testing.T) {
	e := setup(t)
	ref, _ := e.srv.Store.Finding("acme", "F-001-sql-injection")
	ref.F.SetMeta("cvss", "8.1")
	ref.F.SetMeta("severity", "medium")
	rel := filepath.Join("engagements", "acme", "findings", "F-001-sql-injection", "finding.md")
	os.WriteFile(filepath.Join(e.dir, rel), ref.F.Bytes(), 0o644)
	er, _ := e.srv.Store.EngRepo("acme")
	if err := er.Commit([]string{"findings/F-001-sql-injection/finding.md"}, "ext", gitrepo.Author{Name: "x", Email: "x@x"}); err != nil {
		t.Fatal(err)
	}

	rec := e.do(t, "alice", "GET", fpath, nil, nil)
	b := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(b, "Not a CVSS 3.1 base vector") || !strings.Contains(b, "sev-medium") {
		t.Fatalf("code %d body:\n%s", rec.Code, b)
	}
}

func TestSeverityManual(t *testing.T) {
	e := setup(t)
	rec := e.do(t, "alice", "POST", fpath+"/severity", url.Values{"severity": {"low"}}, nil)
	if rec.Code != 200 || !strings.Contains(e.meta(t), "severity: low") {
		t.Fatalf("code %d body:\n%s", rec.Code, rec.Body.String())
	}
	e.do(t, "alice", "POST", fpath+"/cvss", vecForm(nil), nil)
	rec = e.do(t, "alice", "POST", fpath+"/severity", url.Values{"severity": {"low"}}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code %d", rec.Code)
	}
}

// The saved CVSS panel lists every non-standard metric in a table with
// headers: metric, the team standard, the chosen value and the reason.
func TestCVSSReasonsTableInView(t *testing.T) {
	e := setup(t)
	form := vecForm(nil)
	for _, k := range []string{"AC", "C", "I"} {
		form.Set("reason_"+k, "because "+k)
	}
	e.do(t, "alice", "POST", fpath+"/cvss", form, nil)
	b := e.do(t, "alice", "GET", fpath+"/cvss", nil, nil).Body.String()
	for _, h := range []string{"<th class=\"c-metric\">Metric</th>", "<th class=\"c-chosen\">Chosen</th>", "<th>Reason</th>", "because C"} {
		if !strings.Contains(b, h) {
			t.Fatalf("missing %q in CVSS panel:\n%s", h, b)
		}
	}
	if strings.Contains(b, "Standard</th>") {
		t.Fatal("the standard column is implied and not shown")
	}
}

func TestCVSSExplanationTableUnderCalculator(t *testing.T) {
	e := setup(t)
	usualCIA(e)
	b := e.do(t, "alice", "POST", fpath+"/cvss/calc", vecForm(nil), nil).Body.String()
	tbl := strings.Index(b, "Reasoning")
	paste := strings.Index(b, `name="paste"`)
	for _, k := range []string{"AC", "C", "I"} {
		i := strings.Index(b, `<textarea name="reason_`+k+`"`)
		if i < 0 || i < tbl || tbl < paste {
			t.Fatalf("reason_%s textarea missing or not in table under calculator:\n%s", k, b)
		}
	}
	if strings.Contains(b, `name="reason_A"`) || strings.Contains(b, `name="reason_AV"`) {
		t.Fatal("explanation asked for a metric at its standard value")
	}
}

// The editor of a finding without a vector opens at the team's usual values.
// C, I and A have none by default: nothing is picked there, and the finding
// has no score until the user picks. A team that set None for them, as each
// data folder of 1.0 has it, gets None.
func TestCVSSEditorStartsAtUsualValues(t *testing.T) {
	e := setup(t)
	edit := func() string {
		t.Helper()
		return e.do(t, "alice", "GET", fpath+"/cvss/edit", nil, nil).Body.String()
	}
	b := edit()
	form := editorForm(b)
	for k, want := range map[string]string{"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U"} {
		if form.Get(k) != want {
			t.Errorf("%s starts at %q, want %q", k, form.Get(k), want)
		}
	}
	for _, k := range []string{"C", "I", "A"} {
		if form.Has(k) {
			t.Errorf("%s starts at %q, want nothing picked", k, form.Get(k))
		}
	}
	if !strings.Contains(b, `<span class="scorebox">—</span>`) || strings.Contains(cvssFormTag(t, b), "data-unsaved") {
		t.Errorf("a score, or unsaved as opened:\n%s", b)
	}
	if strings.Index(b, `name="C" value="N"`) > strings.Index(b, `name="C" value="H"`) {
		t.Error("None is not the first option")
	}
	usualCIA(e)
	b = edit()
	for _, k := range []string{"C", "I", "A"} {
		if !strings.Contains(b, `name="`+k+`" value="N" checked`) {
			t.Errorf("%s not preselected None:\n%s", k, b)
		}
	}
}

// An impact needs no reason in a new data folder, in either workflow. With
// the config.yaml of 1.0 it needs one until an admin picks — for C, I and A in
// Admin › Structure; the reasons written before stay.
func TestImpactNeedsNoReason(t *testing.T) {
	for _, c := range []struct {
		name, user, admin string
		mk                func(*testing.T) *env
	}{{"standard", "alice", "dora", setup}, {"simple", "anna", "anna", setupSimple}} {
		t.Run(c.name, func(t *testing.T) {
			e := c.mk(t)
			impact := vecForm(map[string]string{"AC": "L"})
			if b := e.do(t, c.user, "POST", fpath+"/cvss/calc", impact, nil).Body.String(); strings.Contains(b, "Not std") || strings.Contains(b, "missing</span>") || strings.Contains(b, `<textarea name="reason_`) {
				t.Fatalf("the editor asks for a reason:\n%s", b)
			}
			missing := func(what string, want int) {
				t.Helper()
				b := e.do(t, c.user, "GET", fpath+"/cvss", nil, nil).Body.String()
				if n := strings.Count(b, "reason missing"); n != want {
					t.Fatalf("%s: %d reasons missing, want %d:\n%s", what, n, want, b)
				}
			}
			if rec := e.do(t, c.user, "POST", fpath+"/cvss", impact, nil); rec.Code != 200 {
				t.Fatalf("save %d:\n%s", rec.Code, rec.Body.String())
			}
			missing("a new folder", 0)

			path := filepath.Join(e.dir, ".yars", "config.yaml")
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			workflow := ""
			if e.srv.flow().Simple {
				workflow = "workflow: simple\n"
			}
			if err := os.WriteFile(path, []byte(workflow+"cvss:\n  standard: {C: N, I: N, A: N}\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			usualCIA(e)
			missing("a folder of 1.0", 2)
			impact.Set("reason_C", "reads every table")
			if rec := e.do(t, c.user, "POST", fpath+"/cvss", impact, nil); rec.Code != 200 {
				t.Fatalf("save %d:\n%s", rec.Code, rec.Body.String())
			}
			missing("with the reason of C", 1)

			v := e.structForm()
			for _, k := range []string{"C", "I", "A"} {
				v.Set("std_"+k, "-")
			}
			v.Set("op", "save")
			if rec := e.do(t, c.admin, "POST", "/admin/structure", v, nil); rec.Code != http.StatusSeeOther {
				t.Fatalf("structure %d:\n%s", rec.Code, between(rec.Body.String(), `class="pstate error"`, "</span>"))
			}
			missing("— on Structure", 0)
			if b := e.do(t, c.user, "GET", fpath+"/cvss", nil, nil).Body.String(); !strings.Contains(b, "reads every table") {
				t.Fatalf("the written reason is gone:\n%s", b)
			}
		})
	}
}

func TestCVSSReasonKeptWhenToggled(t *testing.T) {
	e := setup(t)
	// AC switched back to standard while a typed reason exists: kept in
	// sight, in an optional box
	b := e.do(t, "alice", "POST", fpath+"/cvss/calc", vecForm(map[string]string{"AC": "L", "reason_AC": "typed text"}), nil).Body.String()
	if !strings.Contains(b, `<textarea name="reason_AC" id="reason-AC" rows="2">typed text</textarea>`) || strings.Contains(b, `type="hidden" name="reason_AC"`) {
		t.Fatalf("typed reason dropped:\n%s", b)
	}
	b = e.do(t, "alice", "POST", fpath+"/cvss/calc", vecForm(map[string]string{"AC": "H", "reason_AC": "typed text"}), nil).Body.String()
	if !strings.Contains(b, `<textarea name="reason_AC" id="reason-AC" rows="2">typed text</textarea>`) {
		t.Fatalf("typed reason not restored:\n%s", b)
	}
}

// A stored reason explains the stored value. The editor does not offer it
// for another value: the field is empty and counted as missing, and a Save
// that posts the old words for the new value stores no reason. Back at the
// stored value the reason shows again and a Save keeps it; words typed for
// the new value are kept, also the same words.
func TestCVSSEditorReasonGoesWithItsValue(t *testing.T) {
	e := setup(t)
	usualCIA(e)
	form := func(over map[string]string) url.Values {
		f := vecForm(map[string]string{"PR": "L", "reason_PR": "low account", "reason_AC": "race", "reason_C": "c", "reason_I": "i"})
		for k, v := range over {
			f.Set(k, v)
		}
		return f
	}
	if rec := e.do(t, "alice", "POST", fpath+"/cvss", form(nil), nil); rec.Code != 200 || !strings.Contains(e.meta(t), "PR: low account") {
		t.Fatalf("first save %d:\n%s", rec.Code, e.meta(t))
	}
	const mark = `<input type="hidden" name="reasoncut_PR" value="1">`
	// PR:L to PR:H, the page sends the stored words along
	b := e.do(t, "alice", "POST", fpath+"/cvss/calc", form(map[string]string{"PR": "H"}), nil).Body.String()
	if !strings.Contains(b, `<textarea name="reason_PR" id="reason-PR" rows="2" aria-invalid="true" placeholder="Required"></textarea>`) || !strings.Contains(b, `<span class="pstate error" data-pstate>1 reason missing</span>`) || !strings.Contains(b, mark) {
		t.Fatalf("the old reason is offered for the new value:\n%s", between(b, `<div class="reasoning flush">`, "</form>"))
	}
	if !strings.Contains(b, `<textarea name="reason_AC" id="reason-AC" rows="2">race</textarea>`) {
		t.Fatal("the reason of a metric that did not change is gone")
	}
	// back to PR:L with the emptied field: the stored reason shows again
	back := map[string]string{"reason_PR": "", "reasoncut_PR": "1"}
	b = e.do(t, "alice", "POST", fpath+"/cvss/calc", form(back), nil).Body.String()
	if !strings.Contains(b, `<textarea name="reason_PR" id="reason-PR" rows="2">low account</textarea>`) || strings.Contains(b, "reasoncut_PR") || strings.Contains(b, "missing</span>") {
		t.Fatalf("the stored reason did not come back:\n%s", between(b, `<div class="reasoning flush">`, "</form>"))
	}
	// and a Save from there keeps it
	if rec := e.do(t, "alice", "POST", fpath+"/cvss", form(back), nil); rec.Code != 200 || !strings.Contains(e.meta(t), "PR: low account") {
		t.Fatalf("there and back lost the reason (%d):\n%s", rec.Code, e.meta(t))
	}
	// words typed into the emptied field are the user's, also the same words
	typed := map[string]string{"PR": "H", "reasoncut_PR": "1"}
	b = e.do(t, "alice", "POST", fpath+"/cvss/calc", form(typed), nil).Body.String()
	if !strings.Contains(b, `<textarea name="reason_PR" id="reason-PR" rows="2">low account</textarea>`) || !strings.Contains(b, mark) {
		t.Fatalf("typed words were emptied:\n%s", between(b, `<div class="reasoning flush">`, "</form>"))
	}
	if rec := e.do(t, "alice", "POST", fpath+"/cvss", form(typed), nil); rec.Code != 200 || !strings.Contains(e.meta(t), "PR:H/") || !strings.Contains(e.meta(t), "PR: low account") {
		t.Fatalf("typed reason not saved (%d):\n%s", rec.Code, e.meta(t))
	}
	// a Save that changes the value and posts the stored words: no reason
	rec := e.do(t, "alice", "POST", fpath+"/cvss", form(nil), nil)
	if m := e.meta(t); rec.Code != 200 || !strings.Contains(m, "PR:L/") || strings.Contains(m, "low account") || !strings.Contains(m, "AC: race") {
		t.Fatalf("the old reason was saved for the new value (%d):\n%s", rec.Code, m)
	}
	if !strings.Contains(rec.Body.String(), "reason missing") {
		t.Fatalf("the panel does not say the reason is missing:\n%s", rec.Body.String())
	}
}

// A pushed file may hold cvss_reasons and no vector. The editor's clear
// removes them, also when it posts the per-row bases; a second clear finds
// nothing and makes no commit.
func TestCVSSEditorClearRemovesReasonsWithoutVector(t *testing.T) {
	e := setup(t)
	ref, err := e.srv.Store.Finding("acme", "F-001-sql-injection")
	if err != nil {
		t.Fatal(err)
	}
	if err := ref.F.SetMeta("cvss_reasons", finding.OrderedMap([]string{"PR"}, map[string]string{"PR": "orphan words"})); err != nil {
		t.Fatal(err)
	}
	rel := filepath.Join("engagements", "acme", "findings", "F-001-sql-injection", "finding.md")
	if err := os.WriteFile(filepath.Join(e.dir, rel), ref.F.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	er, _ := e.srv.Store.EngRepo("acme")
	if err := er.Commit([]string{"findings/F-001-sql-injection/finding.md"}, "ext", gitrepo.Author{Name: "x", Email: "x@x"}); err != nil {
		t.Fatal(err)
	}
	if m := e.meta(t); !strings.Contains(m, "orphan words") || strings.Contains(m, "CVSS:3") {
		t.Fatalf("setup:\n%s", m)
	}
	clear := func() url.Values {
		ref, err := e.srv.Store.Finding("acme", "F-001-sql-injection")
		if err != nil {
			t.Fatal(err)
		}
		f := url.Values{"action": {"clear"}}
		for k, b := range store.CVSSRowHashes(ref.F.Meta) {
			f.Set(baseField+k, b)
		}
		return f
	}
	rec := e.do(t, "alice", "POST", fpath+"/cvss", clear(), nil)
	if m := e.meta(t); rec.Code != 200 || strings.Contains(m, "cvss_reasons") || strings.Contains(m, "orphan words") {
		t.Fatalf("clear left the reasons (%d):\n%s", rec.Code, m)
	}
	if got := e.lastCommit(t); got != "alice|F-001: clear CVSS" {
		t.Fatalf("commit %q", got)
	}
	// nothing left to clear: no commit
	if rec := e.do(t, "alice", "POST", fpath+"/cvss", clear(), nil); rec.Code != 200 {
		t.Fatalf("second clear %d", rec.Code)
	}
	if n := testgit.Run(t, filepath.Join(e.dir, "engagements", "acme"), "rev-list", "--count", "--grep=clear CVSS", "HEAD"); n != "1" {
		t.Fatalf("clear commits: %s", n)
	}
}

func TestCVSSEditorUIGuards(t *testing.T) {
	e := setup(t)
	e.do(t, "alice", "POST", fpath+"/cvss", vecForm(nil), nil)
	b := e.do(t, "alice", "GET", fpath+"/cvss/edit", nil, nil).Body.String()
	for _, want := range []string{
		`id="cvss-AV-N"`,                 // radios keep focus across swaps
		`hx-sync="closest form:replace"`, // fast clicks don't race
		`data-enter`,                     // Enter in paste box applies (app.js)
		`data-confirm=`,                  // clear asks first
	} {
		if !strings.Contains(b, want) {
			t.Fatalf("missing %q:\n%s", want, b)
		}
	}
}

// Enter on a metric of the calculator never submits its form: the browser
// would press the form's first button, Clear vector, and its confirm opens
// with the destructive button focused (before: a second or held Enter
// cleared the vector). Any Enter there is stopped (app.js); a plain one is
// the editor's Ctrl+S, also with shortcuts off, as Enter in a text field
// saves (keys.js), and is taken before a field keeps the keys out.
func TestCVSSEnterOnMetric(t *testing.T) {
	e := setup(t)
	if err := e.srv.Store.UpdateCVSS("acme", fdir, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", nil, "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	b := e.do(t, "alice", "GET", fpath+"/cvss/edit", nil, nil).Body.String()
	// the metrics are radios in .cvss-seg, and Clear vector comes before Save
	clear, save := strings.Index(b, `name="action" value="clear" data-confirm=`), strings.Index(b, `<button class="btn save sm w96" aria-keyshortcuts="Control+S">Save</button>`)
	if radio := strings.Index(b, `<div class="seg cvss-seg"`); radio < 0 || !strings.Contains(b[radio:], `<input type="radio" id="cvss-AV-N" name="AV" value="N" checked>`) || clear < 0 || save < clear {
		t.Fatalf("the calculator:\n%s", b)
	}
	app := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	wantAll(t, "app.js", app, "if (evt.key === 'Enter' && evt.target.matches && evt.target.matches('.cvss-seg input[type=radio]')) { evt.preventDefault(); return; }")
	js := e.do(t, "alice", "GET", "/static/keys.js", nil, nil).Body.String()
	const metric = "if (key === 'Enter' && evt.target.matches && evt.target.matches('.cvss-seg input[type=radio]')) {"
	wantAll(t, "keys.js", js, metric, "if (!evt.repeat && !evt.isComposing) yarsSave();")
	disp := js[strings.Index(js, "document.addEventListener('keydown', function (evt) {\n  var key = yarsKeyOf(evt);"):]
	if m, k, f := strings.Index(disp, metric), strings.Index(disp, "if (key === 'Enter' && !yarsKeysOff()"), strings.Index(disp, "(yarsTyping(evt.target) && !yarsPick(evt.target)"); m < 0 || m > k || m > f {
		t.Error("Enter on a metric is not taken before the shortcuts' switch and the field check")
	}
}

func TestSeverityConflict(t *testing.T) {
	e := setup(t)
	b := e.do(t, "alice", "GET", fpath, nil, nil).Body.String()
	if !strings.Contains(b, `name="base"`) {
		t.Fatal("severity form has no base")
	}
	rec := e.do(t, "bob", "POST", fpath+"/severity", url.Values{"severity": {"low"}, "base": {"0000000000000000"}}, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "The finding changed since you read it") {
		t.Fatalf("code %d body:\n%s", rec.Code, rec.Body.String())
	}
}

func TestFindingPageHasCVSSPanel(t *testing.T) {
	e := setup(t)
	b := e.do(t, "alice", "GET", fpath, nil, nil).Body.String()
	if !strings.Contains(b, `id="cvss"`) || strings.Index(b, `id="cvss"`) > strings.Index(b, "<h2>Description</h2>") {
		t.Fatalf("CVSS panel missing or after sections:\n%s", b)
	}
}
