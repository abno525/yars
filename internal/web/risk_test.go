package web

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const settingsPath = "/e/acme/settings"

// riskField is the ninth cell of the General panel as user sees it, the one
// after Brand.
func (e *env) riskField(t *testing.T, user string) string {
	t.Helper()
	rec := e.do(t, user, "GET", settingsPath, nil, nil)
	if rec.Code != 200 {
		t.Fatal(settingsPath, user, rec.Code)
	}
	return riskFieldOf(t, rec.Body.String())
}

// generalCells are the ten cells of the General panel, five rows of two.
func generalCells(t *testing.T, page string) []string {
	t.Helper()
	cells := regexp.MustCompile(`(?m)^      <(?:div|label) class="field">.*$`).FindAllString(between(page, `<div class="fgrid two">`, "\n    </div>"), -1)
	if len(cells) != 10 {
		t.Fatalf("%d cells:\n%s", len(cells), strings.Join(cells, "\n"))
	}
	return cells
}

func riskFieldOf(t *testing.T, page string) string {
	t.Helper()
	cells := generalCells(t, page)
	if !strings.Contains(cells[7], "Brand<") {
		t.Errorf("the cell before is not Brand: %s", cells[7])
	}
	return strings.TrimSpace(cells[8])
}

// riskSelect is the field of a director: was the risk the form was made with,
// gone a stored value that is no severity.
func riskSelect(was, gone, selected string) string {
	s := `<label class="field">Overall risk<input type="hidden" name="risk_was" value="` + was + `"><select name="risk" data-draft>`
	values := []string{"", "critical", "high", "medium", "low", "info"}
	if gone != "" {
		values = append(values, gone)
	}
	for _, v := range values {
		s += `<option value="` + v + `"`
		if v == selected {
			s += " selected"
		}
		if v == "" {
			v = "—"
		}
		s += ">" + v + "</option>"
	}
	return s + "</select></label>"
}

func riskValue(v string) string {
	return `<div class="field"><span class="flabel">Overall risk</span><span class="fvalue" title="` + v + `">` + v + `</span></div>`
}

func (e *env) engagementYAML(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.dir, "engagements", "acme", "engagement.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// saveSettings posts the General form as user, with more fields, and returns
// the page.
func (e *env) saveSettings(t *testing.T, user string, code int, more ...string) string {
	t.Helper()
	f := url.Values{"name": {"ACME Web"}, "client": {""}, "start": {""}, "end": {""}}
	for i := 0; i+1 < len(more); i += 2 {
		f.Set(more[i], more[i+1])
	}
	rec := e.do(t, user, "POST", settingsPath, f, nil)
	if rec.Code != code {
		t.Fatalf("a save with %q: %d, want %d", more, rec.Code, code)
	}
	return rec.Body.String()
}

// An engagement's General panel has the overall risk its report prints: a
// director picks a severity, the others read it. A page opened before somebody
// changed it does not put the older one back.
func TestEngagementRiskSelect(t *testing.T) {
	e := setup(t)
	shows := func(what, user, want string) {
		t.Helper()
		if got := e.riskField(t, user); got != want {
			t.Errorf("%s, %s:\n%s\nwant\n%s", what, user, got, want)
		}
	}
	none := e.engagementYAML(t)
	shows("no risk", "dora", riskSelect("", "", ""))
	shows("no risk", "alice", riskValue("—"))
	e.saveSettings(t, "dora", http.StatusSeeOther, "risk", "high", "risk_was", "")
	if got := e.engagementYAML(t); got != none+"risk: high\n" {
		t.Errorf("a risk picked:\n%s", got)
	}
	shows("a risk", "dora", riskSelect("high", "", "high"))
	shows("a risk", "alice", riskValue("high"))
	e.saveSettings(t, "dora", http.StatusSeeOther, "name", "One") // a form without the field
	e.saveSettings(t, "dora", http.StatusSeeOther, "name", "Two", "risk", "", "risk_was", "")
	e.saveSettings(t, "dora", http.StatusSeeOther, "name", "Three", "risk", "low", "risk_was", "low")
	if got := e.engagementYAML(t); !strings.Contains(got, "name: Three\n") || !strings.Contains(got, "risk: high\n") {
		t.Errorf("forms without the field, or older than the risk:\n%s", got)
	}
	e.saveSettings(t, "alice", http.StatusForbidden, "risk", "low", "risk_was", "high")
	e.saveSettings(t, "dora", http.StatusSeeOther, "risk", "", "risk_was", "high")
	if got := e.engagementYAML(t); got != none {
		t.Errorf("the risk cleared:\n%s", got)
	}

	// a value that is no severity stays until another is picked
	p := filepath.Join(e.dir, "engagements", "acme", "engagement.yaml")
	for file, name := range map[string]string{"risk: extreme\n": "extreme", "risk: [a]\n": "~"} {
		if err := os.WriteFile(p, []byte(none+file), 0o600); err != nil {
			t.Fatal(err)
		}
		shows(file, "dora", riskSelect(name, name, name))
		shows(file, "alice", riskValue(name))
		e.saveSettings(t, "dora", http.StatusSeeOther, "name", "Four", "risk", name, "risk_was", name)
		if got := e.engagementYAML(t); !strings.Contains(got, "name: Four\n") || !strings.HasSuffix(got, file) {
			t.Errorf("%q after a save of the name:\n%s", file, got)
		}
	}
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	if got := e.riskField(t, "dora"); !strings.Contains(got, `<span class="fvalue"`) {
		t.Errorf("archived: %s", got)
	}
}

// A refused save keeps the risk that was picked, and the next one still
// changes it.
func TestEngagementRiskRefused(t *testing.T) {
	e := setup(t)
	e.saveSettings(t, "dora", http.StatusSeeOther, "risk", "high", "risk_was", "")
	before := e.engagementYAML(t)
	if got := riskFieldOf(t, e.saveSettings(t, "dora", http.StatusBadRequest, "name", "", "risk", "low", "risk_was", "high")); got != riskSelect("high", "", "low") {
		t.Errorf("another field is refused:\n%s", got)
	}
	if got := riskFieldOf(t, e.saveSettings(t, "dora", http.StatusBadRequest, "name", "", "risk", "", "risk_was", "")); got != riskSelect("high", "", "high") {
		t.Errorf("another field of an older form is refused:\n%s", got)
	}
	if got := riskFieldOf(t, e.saveSettings(t, "dora", http.StatusBadRequest, "brand", "nope", "brand_was", "", "risk", "low", "risk_was", "high")); got != riskSelect("high", "", "low") {
		t.Errorf("the brand is refused:\n%s", got)
	}
	const why = "risk must be one of: critical, high, medium, low, info"
	if b := e.saveSettings(t, "dora", http.StatusBadRequest, "risk", "worse", "risk_was", "high"); !strings.Contains(b, `<span class="pstate error" title="`+why+`">`+why+`</span>`) || riskFieldOf(t, b) != riskSelect("high", "worse", "worse") {
		t.Errorf("no severity:\n%s", between(b, "<h2>General</h2>", `<div class="pfoot`))
	}
	if got := e.engagementYAML(t); got != before {
		t.Errorf("a refused save wrote:\n%s", got)
	}
}

// In the simple workflow everyone sets it.
func TestEngagementRiskSimple(t *testing.T) {
	e := setupSimple(t)
	e.saveSettings(t, "ben", http.StatusSeeOther, "risk", "medium", "risk_was", "")
	if got := e.riskField(t, "ben"); got != riskSelect("medium", "", "medium") {
		t.Errorf("ben:\n%s", got)
	}
}
