package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
)

// A save that leads back to its own page says Saved there once, in the slot of
// the panel that was saved: the page looks as it did before otherwise.
func TestSavedIsSaidOnce(t *testing.T) {
	e := setup(t)
	const said = `<span class="pstate">Saved</span>`
	const pw = "long enough pw"
	for _, c := range []struct {
		user, page, post string
		form             url.Values
		from, to         string // where the slot is
	}{
		{"alice", "/settings", "/settings/account", url.Values{"email": {"alice@acme.test"}}, `id="account"`, `<button`},
		{"alice", "/settings", "/settings/prefs", url.Values{"theme": {"dark"}, "keys": {"on"}}, `id="prefs"`, `<button`},
		{"alice", "/settings", "/settings/notifications", url.Values{"n": {"approved.app"}}, `id="notifications"`, `<button`},
		{"dora", "/admin/ai", "/admin/ai", url.Values{"provider": {"off"}}, `<h2>AI provider</h2>`, `<button`},
		{"dora", settingsPath, settingsPath, url.Values{"name": {"New name"}, "client": {""}, "start": {""}, "end": {""}}, `<h2>General</h2>`, `</div>`},
		// last: it ends the session the others are sent with
		{"alice", "/settings", "/settings/password", url.Values{"current": {"pw"}, "new": {pw}, "repeat": {pw}}, `id="password"`, `<button`},
	} {
		get := func(path string) string {
			t.Helper()
			rec := e.do(t, c.user, "GET", path, nil, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: %s is %d", c.post, path, rec.Code)
			}
			return rec.Body.String()
		}
		if strings.Contains(get(c.page), said) {
			t.Errorf("%s: said before the save", c.post)
		}
		rec := e.do(t, c.user, "POST", c.post, c.form, nil)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != c.page {
			t.Fatalf("%s: %d to %q", c.post, rec.Code, rec.Header().Get("Location"))
		}
		for _, ck := range rec.Result().Cookies() {
			if ck.Name == auth.CookieName {
				e.toks[c.user] = ck.Value
			}
		}
		get("/") // another page neither says it nor uses it up
		b := get(c.page)
		if !strings.Contains(between(b, c.from, c.to), said) || strings.Count(b, said) != 1 {
			t.Errorf("%s: the panel does not say it:\n%s", c.post, between(b, c.from, c.to))
		}
		if strings.Contains(get(c.page), said) {
			t.Errorf("%s: said a second time", c.post)
		}
	}

	// nothing was saved
	if rec := e.do(t, "alice", "POST", "/settings/account", url.Values{"email": {"not an email"}}, nil); rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), said) {
		t.Errorf("a refused save: %d", rec.Code)
	}
	if strings.Contains(e.do(t, "alice", "GET", "/settings", nil, nil).Body.String(), said) {
		t.Error("said after a refused save")
	}
}

// The slot stands beside Save in every panel of Settings that has one, so
// nothing moves for the word.
func TestSettingsPanelsHaveAStateSlot(t *testing.T) {
	page := setup(t).do(t, "alice", "GET", "/settings", nil, nil).Body.String()
	for id, slot := range map[string]string{"account": ` error" title="">`, "password": ` error" title="">`, "prefs": `">`, "notifications": `">`} {
		head := between(page, `id="`+id+`"`, "</div></div>")
		if !strings.Contains(head, `</h2><div class="actions"><span class="pstate`+slot+`</span><button class="btn save sm w96">`) {
			t.Errorf("%s:\n%s", id, head)
		}
	}
}
