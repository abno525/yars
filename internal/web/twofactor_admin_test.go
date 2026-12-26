package web

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
)

// An admin turns off the second factor of somebody who lost the phone: that
// account's sessions end and its password alone logs in. Their own they turn
// off in Settings, where a code is asked.
func TestAdminResetsTwoFactor(t *testing.T) {
	e := setup(t)
	e.addUser(t, config.User{Username: "dir2", Role: "director"})
	e.factorOn(t, "alice")
	e.factorOn(t, "dora")
	row := func(user string) string {
		return between(e.do(t, "dora", "GET", "/admin/users", nil, nil).Body.String(), `id="row-user-`+user+`"`, "</tr>")
	}
	const off = `<button type="button" class="btn danger sm w112" disabled>Reset 2FA</button>`
	if r := row("alice"); !strings.Contains(r, "<td>On</td>") || !strings.Contains(r, `action="/admin/users/alice/two-factor/reset"><button class="btn danger sm w112" data-confirm="Reset the two-factor login of alice?">Reset 2FA</button>`) {
		t.Errorf("alice's row:\n%s", r)
	}
	if r := row("bob"); !strings.Contains(r, `<td><span class="muted">—</span></td>`) || !strings.Contains(r, off) {
		t.Errorf("bob's row:\n%s", r)
	}
	if r := row("dora"); !strings.Contains(r, "<td>On</td>") || !strings.Contains(r, off) {
		t.Errorf("the own row:\n%s", r)
	}
	const path = "/admin/users/alice/two-factor/reset"
	if rec := e.do(t, "dir2", "POST", path, url.Values{}, nil); rec.Code != http.StatusForbidden || !e.hasFactor(t, "alice") {
		t.Fatalf("by a director: %d", rec.Code)
	}
	if rec := e.do(t, "dora", "POST", "/admin/users/dora/two-factor/reset", url.Values{}, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Your own: in Settings") || !e.hasFactor(t, "dora") {
		t.Fatalf("the own: %d", rec.Code)
	}
	if rec := e.do(t, "dora", "POST", path, url.Values{}, nil); rec.Code != http.StatusSeeOther || e.hasFactor(t, "alice") {
		t.Fatalf("reset: %d", rec.Code)
	}
	if rec := e.do(t, "alice", "GET", "/inbox", nil, nil); rec.Code != http.StatusSeeOther {
		t.Errorf("alice's session: %d", rec.Code)
	}
	if rec, _ := e.password(t, "alice", ""); cookieOf(rec, auth.CookieName) == "" {
		t.Error("the password alone does not log in")
	}
	// again: nothing to reset, no second row
	e.do(t, "dora", "POST", path, url.Values{}, nil)
	if got := e.factorAudit(t); !slices.Equal(got, []string{"dora alice reset"}) {
		t.Errorf("audit %q", got)
	}
	if b := e.do(t, "dora", "GET", "/admin/activity", nil, nil).Body.String(); !strings.Contains(b, ">user.2fa<") {
		t.Error("Activity lacks the reset")
	}
	if rec := e.do(t, "dora", "POST", "/admin/users/ghost/two-factor/reset", url.Values{}, nil); rec.Code != http.StatusNotFound {
		t.Errorf("an unknown account: %d", rec.Code)
	}
}
