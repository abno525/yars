package web

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// The Dismissed table says how many matches a dismissal covers, in the cell
// that names who dismissed it: the cell is in every row, so nothing moves.
func TestDismissedRowShowsWhatItCovers(t *testing.T) {
	e := setupSerial(t)
	e.rules(t, "- id: letter-i\n  level: warning\n  target: title\n  regex_forbid: 'i'\n  message: no letter i\n", nil)
	ref, err := e.srv.Store.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	n := strings.Count(ref.F.Meta.Title, "i")
	if n < 2 {
		t.Fatalf("the title %q has the letter %d times: the test needs two", ref.F.Meta.Title, n)
	}
	form := url.Values{"rule": {"letter-i"}, "target": {"title"}, "quote": {"i"}, "reason": {"fine"}}
	if rec := e.do(t, "dora", "POST", fpath+"/checks/dismiss", form, nil); rec.Code != http.StatusOK {
		t.Fatalf("dismiss %d\n%s", rec.Code, rec.Body.String())
	}
	panel := checksPanel(t, e.do(t, "dora", "GET", fpath, nil, nil).Body.String())
	for _, want := range []string{`<th class="c-where">Covers · By</th>`, `>` + strconv.Itoa(n) + ` · dora</td>`} {
		if !strings.Contains(panel, want) {
			t.Fatalf("the panel lacks %s:\n%s", want, panel)
		}
	}
	// a posted number is not taken: the server counts
	form.Set("covers", "99")
	e.do(t, "dora", "POST", fpath+"/checks/dismiss", form, nil)
	if panel := checksPanel(t, e.do(t, "dora", "GET", fpath, nil, nil).Body.String()); !strings.Contains(panel, `>`+strconv.Itoa(n)+` · dora</td>`) {
		t.Fatalf("a posted count was taken:\n%s", panel)
	}
}

// Results of a script without a quote are a row each, and the form of a row
// names its result by the message: the other one stays open.
func TestDismissOneOfTwoWithoutAQuote(t *testing.T) {
	e := setupSerial(t)
	e.rules(t, "- id: scr\n  level: warning\n  script: two.sh\n", map[string]string{
		"two.sh": "#!/bin/sh\ncat >/dev/null\necho '[{\"message\":\"No proof of concept\"},{\"message\":\"No affected version\"}]'\n"})
	e.checked(t, "acme", fdir)
	open := func(p string) string { before, _, _ := strings.Cut(p, `<details class="dismissed"`); return before }
	panel := checksPanel(t, e.do(t, "alice", "GET", fpath, nil, nil).Body.String())
	for _, m := range []string{"No proof of concept", "No affected version"} {
		if !strings.Contains(open(panel), `<input type="hidden" name="quote" value=""><input type="hidden" name="message" value="`+m+`">`) {
			t.Fatalf("no row to dismiss %q:\n%s", m, panel)
		}
	}
	form := url.Values{"rule": {"scr"}, "target": {"finding"}, "quote": {""}, "message": {"No affected version"}, "reason": {"all are"}}
	for _, c := range []struct {
		path  string
		stays bool
	}{{"/checks/dismiss", false}, {"/checks/undismiss", true}} {
		rec := e.do(t, "alice", "POST", fpath+c.path, form, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %d\n%s", c.path, rec.Code, rec.Body.String())
		}
		p := rec.Body.String()
		if !strings.Contains(open(p), ">No proof of concept<") || strings.Contains(open(p), ">No affected version<") != c.stays || strings.Contains(p, `<details class="dismissed"`) == c.stays {
			t.Fatalf("%s:\n%s", c.path, p)
		}
	}
}

// A result that was dismissed as a warning is in the open rows of the panel
// once its rule is an error, and among what holds Submit.
func TestDismissedWarningIsOpenAsAnError(t *testing.T) {
	e := setupSerial(t)
	e.gateClean(t)
	rule := "- id: letter-i\n  level: warning\n  target: title\n  regex_forbid: 'i'\n  message: no letter i\n"
	e.rules(t, rule, nil)
	form := url.Values{"rule": {"letter-i"}, "target": {"title"}, "quote": {"i"}, "reason": {"fine"}}
	if rec := e.do(t, "alice", "POST", fpath+"/checks/dismiss", form, nil); rec.Code != http.StatusOK {
		t.Fatalf("dismiss %d\n%s", rec.Code, rec.Body.String())
	}
	if panel := checksPanel(t, e.do(t, "alice", "GET", fpath, nil, nil).Body.String()); !strings.Contains(panel, `<details class="dismissed"`) {
		t.Fatalf("the warning is not dismissed:\n%s", panel)
	}
	e.rules(t, strings.Replace(rule, "warning", "error", 1), nil)
	p := e.do(t, "alice", "GET", fpath, nil, nil).Body.String()
	if panel := checksPanel(t, p); strings.Contains(panel, `<details class="dismissed"`) || !strings.Contains(panel, "lvl-error") {
		t.Errorf("the error is not open:\n%s", panel)
	}
	if wf := wfBar(t, p); !strings.Contains(wf, ">1 error to fix<") {
		t.Errorf("the error does not hold Submit:\n%s", wf)
	}
}
