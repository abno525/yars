package web

import (
	"strings"
	"testing"
)

// navOf is the top bar's nav of a page.
func navOf(t *testing.T, b string) string {
	t.Helper()
	if !strings.Contains(b, `<nav class="nav">`) {
		t.Fatalf("no top bar nav:\n%s", b)
	}
	return between(b, `<nav class="nav">`, "</nav>")
}

// Every account has Templates in the top bar, between Inbox and Admin, in
// both workflows; it has no key of its own (t starts the team board's t b).
// It is lit on the templates list, a template and its history, and nowhere
// else.
func TestTemplatesNavLink(t *testing.T) {
	e := setup(t)
	e.addTemplate(t, "hsts", "Missing HSTS header")
	const off, on = `<a class="" href="/templates">Templates</a>`, `<a class="on" href="/templates">Templates</a>`
	for _, u := range []string{"alice", "bob", "carol", "dora"} {
		nav := navOf(t, e.do(t, u, "GET", "/e/acme", nil, nil).Body.String())
		in, tp := strings.Index(nav, `id="inbox-nav"`), strings.Index(nav, off)
		if tp < 0 || tp < in {
			t.Fatalf("%s: no Templates after Inbox:\n%s", u, nav)
		}
		if a := strings.Index(nav, `href="/admin"`); u == "dora" && a < tp {
			t.Fatalf("%s: Admin is not after Templates:\n%s", u, nav)
		}
	}
	for _, path := range []string{"/templates", "/templates/hsts", "/templates/hsts/history"} {
		nav := navOf(t, e.do(t, "alice", "GET", path, nil, nil).Body.String())
		if !strings.Contains(nav, on) || strings.Count(nav, `class="on"`) != 1 {
			t.Errorf("%s: Templates is not the one lit item:\n%s", path, nav)
		}
	}
	for _, path := range []string{"/e/acme", fshort, "/inbox", "/settings"} {
		if nav := navOf(t, e.do(t, "alice", "GET", path, nil, nil).Body.String()); strings.Contains(nav, on) {
			t.Errorf("%s lights Templates", path)
		}
	}
	s := setupSimple(t)
	for _, u := range []string{"anna", "ben"} {
		if nav := navOf(t, s.do(t, u, "GET", "/e/acme", nil, nil).Body.String()); !strings.Contains(nav, off) {
			t.Errorf("simple workflow, %s: no Templates:\n%s", u, nav)
		}
	}
}
