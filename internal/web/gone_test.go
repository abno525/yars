package web

import (
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// partURLs are the addresses that the parts of the page b fetch themselves
// again, without those outside the finding (the Inbox badge).
func partURLs(t *testing.T, b string) []string {
	t.Helper()
	var out []string
	for _, tag := range regexp.MustCompile(`<[a-z]+ [^>]*data-sse[ >][^>]*`).FindAllString(b, -1) {
		if m := regexp.MustCompile(`hx-get="([^"]+)"`).FindStringSubmatch(tag); m != nil && strings.HasPrefix(m[1], fshort) {
			out = append(out, strings.ReplaceAll(m[1], "&amp;", "&"))
		}
	}
	return out
}

// Every part of a finding's page asks for a reload once the finding is gone:
// one that answered 404 alone would show its own message beside the others.
func TestPartsOfAGoneFindingReload(t *testing.T) {
	e := setup(t)
	e.rules(t, "rules: []\n", nil)
	parts := partURLs(t, e.do(t, "alice", "GET", fpath, nil, nil).Body.String())
	parts = append(parts, partURLs(t, e.do(t, "alice", "GET", fpath+"/s/Impact/edit", nil, nil).Body.String())...)
	all := strings.Join(parts, "\n")
	for _, p := range []string{"/head", "/details", "/assets", "/cvss", "/refs", "/s/Impact", "/s/Impact/presence", "/workflow", "/attachments", "/checks", "/chat"} {
		if !strings.Contains(all+"\n", fshort+p+"\n") && !strings.Contains(all, fshort+p+"?") {
			t.Fatalf("no part %s:\n%s", p, all)
		}
	}
	e.newEng(t, "beta", "alice")
	e.moveOn(t, "acme", fdir, "beta")
	for who, say := range map[string]string{"alice": "the finding was moved to beta; it is F-001 there", "bob": "404 page not found"} {
		for _, p := range parts {
			rec := e.do(t, who, "GET", p, nil, nil)
			if rec.Code != 404 || rec.Header().Get("HX-Refresh") != "true" || strings.TrimSpace(rec.Body.String()) != say {
				t.Errorf("%s, %s: %d, HX-Refresh %q: %s", who, p, rec.Code, rec.Header().Get("HX-Refresh"), rec.Body.String())
			}
		}
	}
}

// What is sent to the old address of a moved finding is answered with the new
// place, for who may see it there. A 404: htmx puts a 409 in the place of the
// editor with the text.
func TestSaveAtTheOldAddress(t *testing.T) {
	e := setup(t)
	e.newEng(t, "beta", "alice")
	at := e.moveOn(t, "acme", fdir, "beta")
	before := e.do(t, "alice", "GET", at, nil, nil).Body.String()
	hx := map[string]string{"HX-Request": "true"}
	for what, send := range map[string]func(who string) *httptest.ResponseRecorder{
		"title": func(who string) *httptest.ResponseRecorder {
			return e.do(t, who, "POST", fshort+"/title", url.Values{"title": {"typed"}}, hx)
		},
		"section": func(who string) *httptest.ResponseRecorder {
			return e.do(t, who, "POST", fshort+"/s/Impact", url.Values{"body": {"typed"}}, hx)
		},
		"details": func(who string) *httptest.ResponseRecorder {
			return e.do(t, who, "POST", fshort+"/details", url.Values{"d:Location": {"typed"}}, hx)
		},
		"Save all": func(who string) *httptest.ResponseRecorder {
			return e.do(t, who, "POST", fshort+"/save-all", url.Values{"part": {"s/Impact"}, "s/Impact/body": {"typed"}}, hx)
		},
		"chat": func(who string) *httptest.ResponseRecorder {
			return e.do(t, who, "POST", fshort+"/chat", url.Values{"text": {"typed"}}, hx)
		},
		"Cancel": func(who string) *httptest.ResponseRecorder {
			return e.do(t, who, "GET", fshort+"/s/Impact", nil, hx)
		},
	} {
		if rec := send("alice"); rec.Code != 404 || strings.TrimSpace(rec.Body.String()) != "the finding was moved to beta; it is F-001 there" {
			t.Errorf("%s: %d %s", what, rec.Code, rec.Body.String())
		}
		// not on the team of beta: as for a finding that never was
		if rec := send("bob"); rec.Code != 404 || strings.TrimSpace(rec.Body.String()) != "404 page not found" {
			t.Errorf("%s, the old team only: %d %s", what, rec.Code, rec.Body.String())
		}
	}
	if b := e.do(t, "alice", "GET", at, nil, nil).Body.String(); strings.Contains(b, "typed") || strings.Contains(before, "typed") {
		t.Error("something was written into the moved finding")
	}
}

// The page stays while something unsaved is on it: the text is kept as a draft
// and the reason is said once. No test runs the scripts: these are pins of their
// text.
func TestPageOfAGoneFindingStaysWithUnsavedText(t *testing.T) {
	app := script(t, "app.js")
	gate := jsFunc(t, app, "var yarsGoneSay = {};", "\n});")
	at := -1
	for _, want := range []string{
		"document.addEventListener('htmx:beforeOnLoad', function (evt) {",
		"if (!x || x.status !== 404 || !x.getResponseHeader('HX-Refresh')) return;",
		"if (!yarsDirty(document) && !yarsFilesOut()) return;",
		"evt.preventDefault();",
		"yarsNotSaved('Not saved');",
		"yarsSayOnce(yarsGoneSay, yarsOwn(evt.detail), x.responseText.trim());",
	} {
		i := strings.Index(gate, want)
		if i <= at {
			t.Errorf("missing or in another place: %s\n%s", want, gate)
		}
		at = i
	}
	// the finding does not come back: no answer ends it
	if strings.Contains(app, "yarsGoneSay.said") {
		t.Error("the reason can be said by the page again")
	}
	// htmx asks before it follows the header, and a stop there is a stop
	js := script(t, "htmx.min.js")
	ask, follow := strings.Index(js, `"htmx:beforeOnLoad",e))return;`), strings.Index(js, `getResponseHeader("HX-Refresh")`)
	if ask < 0 || follow < ask {
		t.Errorf("htmx reloads without asking: %d %d", ask, follow)
	}
}
