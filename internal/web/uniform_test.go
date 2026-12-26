package web

import (
	"maps"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// Tests of what every page has in common: the colours of the buttons, the side
// Cancel stands on, frames, checkboxes and table heads.

// aButton is a button, or a link or summary that looks like one: its tag's
// attributes and what is in it.
var aButton = regexp.MustCompile(`(?s)<(?:a|button|summary)\b([^>]*\bclass="btn\b[^>]*)>(.*?)</(?:a|button|summary)>`)

var aClass = regexp.MustCompile(`\bclass="([^"]*)"`)

// buttonsOf are the words on the buttons of b that have the class look.
func buttonsOf(b, look string) []string {
	var out []string
	for _, m := range aButton.FindAllStringSubmatch(b, -1) {
		if c := aClass.FindStringSubmatch(m[1]); c != nil && slices.Contains(strings.Fields(c[1]), look) {
			out = append(out, strings.TrimSpace(m[2]))
		}
	}
	return out
}

// templateFiles are the names of all templates.
func templateFiles(t *testing.T) []string {
	t.Helper()
	files, err := os.ReadDir("templates")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range files {
		out = append(out, f.Name())
	}
	return out
}

// Orange is the one main step of a page: no page has two orange buttons,
// whoever looks at it.
func TestOneOrangeButton(t *testing.T) {
	e := whoFx(t)
	if err := os.MkdirAll(e.srv.Export.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	e.jira(t, false) // Settings has a form for a key, Destinations a row
	e.rules(t, styleRules, nil)
	n := e.lead(t, "pen", "Verbose stack trace", "api.acme.test", "info") // a finding can be made of it
	paths := map[string][]string{
		"/admin/rules?new=1":             mayUse["admin"],
		"/e/acme/board?new=1":            mayUse["team"],
		"/e/acme/export/setup?edit=jira": mayUse["director"],

		"/e/acme/board?n=" + store.NoteID(n.Num): mayUse["team"],
	}
	for _, r := range whoMayRoutes(t) {
		if r.method == "GET" && r.pattern != "/events" && r.pattern != "/e/{eng}/delete" { // a stream does not end; Delete has none
			paths[r.path()] = mayUse[r.who]
		}
	}
	if seen := e.countOrange(t, paths); seen < 50 {
		t.Errorf("%d orange buttons on all pages: they are not found any more", seen)
	}
	// the pages of an archived engagement
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	maps.DeleteFunc(paths, func(path string, _ []string) bool { return !strings.HasPrefix(path, "/e/acme") })
	e.countOrange(t, paths)
	// Export has another only where a finished file waits
	if got := buttonsOf(templateText(t, "export.html"), "primary"); len(got) != 1 {
		t.Errorf("export.html: orange are %q", got)
	}
}

// countOrange looks at each of paths as its users: how many orange buttons
// there are in all.
func (e *env) countOrange(t *testing.T, paths map[string][]string) int {
	t.Helper()
	seen := 0
	for path, users := range paths {
		for _, u := range users {
			got := buttonsOf(e.do(t, u, "GET", path, nil, nil).Body.String(), "primary")
			if len(got) > 1 {
				t.Errorf("GET %s by %s has %d orange buttons: %q", path, u, len(got), got)
			}
			seen += len(got)
		}
	}
	return seen
}

// The simple workflow has pages of its own.
func TestOneOrangeButtonSimple(t *testing.T) {
	e := setupSimple(t)
	both := []string{"anna", "ben"}
	paths := map[string][]string{fpath: both, "/": both, "/inbox": both, "/engagements": both, "/settings": both, "/templates": both,
		"/e/acme": both, "/e/acme/report": both, "/e/acme/settings": both, "/e/acme/findings/new": both, "/e/acme/retest": both, "/admin/users": {"anna"}}
	if seen := e.countOrange(t, paths); seen < 8 { // a draft
		t.Errorf("%d orange buttons: they are not found any more", seen)
	}
	e.toCompleteSimple(t)
	e.countOrange(t, paths)
}

// The workflow bar has one orange button too: Check while the checks are
// stale, else the last step the viewer can take now.
func TestOneOrangeButtonOnTheBar(t *testing.T) {
	slot := func(name string, off bool, class string) wfSlot {
		return wfSlot{wfAction: wfAction{Name: name, Disabled: off}, Slot: name, Class: class, Present: true}
	}
	for _, c := range []struct {
		what  string
		check wfCheck
		slots []wfSlot
		want  string
	}{
		{"a draft", wfCheck{Class: "secondary"}, []wfSlot{slot("submit", false, "primary"), slot("withdraw", false, "danger")}, "submit"},
		{"a draft with stale checks", wfCheck{Class: "primary"}, []wfSlot{slot("submit", false, "primary"), slot("withdraw", false, "danger")}, "check"},
		{"stale checks while a fix runs", wfCheck{Class: "primary", Busy: true}, []wfSlot{slot("submit", false, "primary")}, "submit"},
		{"not signed off", wfCheck{Class: "secondary"}, []wfSlot{slot("return", false, "danger"), slot("clear", false, "primary"), slot("approve", true, "primary")}, "clear"},
		{"signed off", wfCheck{Class: "secondary"}, []wfSlot{slot("return", false, "danger"), slot("clear", false, "primary"), slot("approve", false, "primary")}, "approve"},
		{"nothing can be done yet", wfCheck{Class: "secondary"}, []wfSlot{slot("clear", true, "primary"), slot("approve", true, "primary")}, "approve"},
		{"complete", wfCheck{Class: "secondary"}, []wfSlot{slot("reopen", false, "secondary"), slot("report", false, "primary")}, "report"},
		{"reported", wfCheck{Class: "secondary"}, []wfSlot{slot("unreport", false, "secondary"), slot("withdraw", false, "danger")}, ""},
	} {
		v := wfView{Check: c.check, Slots: c.slots}
		v.oneMain()
		var got []string
		if v.Check.Class == "primary" {
			got = append(got, "check")
		}
		for _, sl := range v.Slots {
			switch sl.Class {
			case "primary":
				got = append(got, sl.Name)
			case "save", "secondary", "danger":
			default:
				t.Errorf("%s: %s is %q", c.what, sl.Name, sl.Class)
			}
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: orange are %q, want %q", c.what, got, c.want)
		}
	}
}

// On the page itself: a director who can sign off and approve sees Approve in
// orange and Sign off in navy.
func TestApproveIsTheMainStep(t *testing.T) {
	e := setup(t)
	e.toVerification(t)
	if err := e.srv.Store.Transition("acme", fdir, workflow.Clear, "", wBob); err != nil {
		t.Fatal(err)
	}
	wf := wfSection(t, e.do(t, "dora", "GET", fpath, nil, nil).Body.String())
	if got := buttonsOf(wf, "primary"); !slices.Equal(got, []string{"Approve"}) {
		t.Errorf("orange: %q", got)
	}
	if got := buttonsOf(wf, "save"); !slices.Contains(got, "Sign off") {
		t.Errorf("navy: %q", got)
	}
}

// The words of a button say its colour: Save is navy, what deletes is red.
func TestColourOfAButton(t *testing.T) {
	word := regexp.MustCompile(`^(Delete|Remove|Revoke|Purge|Turn off|Reset 2FA)$`)
	found := map[string]int{}
	for _, f := range templateFiles(t) {
		src := templateText(t, f)
		for _, look := range []string{"primary", "secondary", "ghost", "danger", "save"} {
			for _, l := range buttonsOf(src, look) {
				if word.MatchString(l) {
					found[look]++
					if look != "danger" {
						t.Errorf("%s: %s is %s", f, l, look)
					}
				}
				if strings.HasPrefix(l, "Save") && look != "save" {
					t.Errorf("%s: %s is %s", f, l, look)
				}
				if l == "Copy" && look != "save" {
					t.Errorf("%s: %s is %s", f, l, look)
				}
			}
		}
	}
	if found["danger"] < 12 {
		t.Errorf("%d red buttons: they are not found any more", found["danger"])
	}
	// Copy has one size too
	for _, f := range templateFiles(t) {
		for _, m := range aButton.FindAllStringSubmatch(templateText(t, f), -1) {
			if strings.Contains(m[1], "data-copy=") && !strings.Contains(m[1], `class="btn save sm w96"`) {
				t.Errorf("%s: another Copy: %s", f, m[0])
			}
		}
	}
	if own := styleSheet(t).selectorsWith(".clonebar .btn"); own != nil {
		t.Errorf("style.css: %q", own)
	}
	// a webhook is added in orange and saved in navy; the file of a job is the
	// step that is left
	tplHas(t, "admin_webhooks.html", `<button class="btn {{if .Form.ID}}save{{else}}primary{{end}} w112">{{if .Form.ID}}Save{{else}}Add{{end}}</button>`)
	tplHas(t, "export.html", `{{- if .Download}}<a class="btn primary sm w128" href="{{.Download}}">Download</a>`)
}

// The rows of the Inbox have one button each, so none of them is orange.
func TestInboxRowsAreNotOrange(t *testing.T) {
	e := setup(t)
	e.toVerification(t)
	e.do(t, "bob", "POST", fpath+"/action/return", url.Values{"reason": {"Say more"}}, nil)
	b := e.do(t, "alice", "GET", "/inbox", nil, nil).Body.String()
	if got := buttonsOf(b, "primary"); got != nil {
		t.Errorf("orange: %q", got)
	}
	if got := buttonsOf(b, "save"); !slices.Contains(got, "Fix") {
		t.Errorf("navy: %q", got)
	}
}
