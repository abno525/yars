package web

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/store"
)

// whoMay is every address behind the login and who may use it. An address
// that is not here fails TestWhoMay: say who it is for, then add it.
//
//	account   everyone who is logged in
//	admin     the admin flag
//	creator   a director or an admin
//	team      the engagement's team, directors and admins who see it
//	reviewer  of the team: a reviewer, the finding's author, a lead, a director
//	author    of the team: the finding's author, a lead, a director
//	lead      of the team: a lead, a director
//	manager   of the team: a lead, a director, an admin
//	director  a director; a lead is refused
//
// It is what the address itself asks. What depends on more than the account
// (a finding's status, whose message it is, which action a form names) is
// marked with * and has tests of its own.
const whoMay = `
GET /{$} account
GET /engagements account
GET /events team
GET /go account
GET /go/search account
GET /search account
GET /inbox account
GET /inbox/badge account
POST /inbox/board/read account
POST /inbox/check-stale account
POST /inbox/bulk account *
POST /logout account
GET /notifications account
GET /notifications/{id} account
POST /notifications/{id} account
POST /notifications/read account
GET /password account
POST /password account
GET /docs account
GET /docs/scripts account
GET /docs/{page} account
POST /preview account

GET /settings account
POST /settings/account account
POST /settings/password account
POST /settings/prefs account
GET /settings/tokens/new account
POST /settings/tokens/new account
POST /settings/tokens/{id}/revoke account *
POST /settings/connections account
POST /settings/connections/{service}/remove account
POST /settings/notifications account
GET /settings/two-factor account
POST /settings/two-factor account
GET /settings/two-factor/codes account
POST /settings/two-factor/codes account
GET /settings/two-factor/off account
POST /settings/two-factor/off account
GET /settings/two-factor/recovery account

GET /templates account
POST /templates/new account
GET /templates/{slug} account
GET /templates/{slug}/history account
POST /templates/{slug} account
POST /templates/{slug}/delete account
GET /templates/{slug}/s/{section} account
GET /templates/{slug}/s/{section}/edit account
POST /templates/{slug}/s/{section} account
GET /templates/{slug}/cvss account
GET /templates/{slug}/cvss/edit account
POST /templates/{slug}/cvss/calc account
POST /templates/{slug}/cvss account
GET /templates/{slug}/details account
GET /templates/{slug}/details/edit account
POST /templates/{slug}/details account
GET /templates/{slug}/refs account
GET /templates/{slug}/refs/edit account
POST /templates/{slug}/refs account

GET /admin admin
GET /admin/engagements account
GET /admin/health admin
GET /admin/activity admin
POST /admin/activity/sessions/{id}/revoke admin
POST /admin/activity/tokens/{id}/revoke admin
GET /admin/tokens admin
GET /admin/ai admin
POST /admin/ai admin
POST /admin/ai/test admin
GET /admin/rules admin
POST /admin/rules/save admin
POST /admin/rules/toggle admin
POST /admin/rules/delete admin
POST /admin/rules/require-check admin
POST /admin/rules/max-running admin
POST /admin/rules/bench admin
POST /admin/rules/try admin
POST /admin/rules/starter admin
POST /admin/rules/import admin
GET /admin/rules/export admin
GET /admin/rules/bench/findings admin
GET /admin/structure admin
POST /admin/structure admin
GET /admin/system admin
POST /admin/system/backup admin
POST /admin/system/backup/keys admin
POST /admin/system/check admin
POST /admin/system/retention admin
POST /admin/system/restore admin
POST /admin/system/sync admin
POST /admin/system/reindex admin
POST /admin/system/migrate admin
POST /admin/system/debug admin
GET /admin/users admin
POST /admin/users admin
POST /admin/users/two-factor admin
POST /admin/users/admin-sight admin
POST /admin/users/{name}/role admin
POST /admin/users/{name}/admin admin
POST /admin/users/{name}/disabled admin
POST /admin/users/{name}/reset admin
POST /admin/users/{name}/unlock admin
POST /admin/users/{name}/two-factor/reset admin
GET /admin/users/{name}/tokens/new admin
POST /admin/users/{name}/tokens/new admin
GET /admin/webhooks admin
POST /admin/webhooks admin
POST /admin/webhooks/{id} admin
POST /admin/webhooks/{id}/toggle admin
POST /admin/webhooks/{id}/delete admin
POST /admin/webhooks/{id}/rotate admin
POST /admin/webhooks/{id}/test admin
POST /admin/webhooks/deliveries/{id}/redeliver admin

GET /engagements/new creator
POST /engagements/new creator

GET /e/{eng} team
GET /e/{eng}/overview team
GET /e/{eng}/contacts team
GET /e/{eng}/contacts/edit team
POST /e/{eng}/contacts team
GET /e/{eng}/accounts team
GET /e/{eng}/accounts/edit team
POST /e/{eng}/accounts team
GET /e/{eng}/board team
POST /e/{eng}/board team
GET /e/{eng}/board/n/{note} team
POST /e/{eng}/board/n/{note}/{act} team *
GET /e/{eng}/coverage team
GET /e/{eng}/coverage/{chapter} team
GET /e/{eng}/coverage/{chapter}/edit team
POST /e/{eng}/coverage/{chapter} team
GET /e/{eng}/report team
GET /e/{eng}/report/s/{section} team
GET /e/{eng}/report/s/{section}/edit team
POST /e/{eng}/report/s/{section} team
POST /e/{eng}/report/order team
GET /e/{eng}/report/targets/{list} team
GET /e/{eng}/report/targets/{list}/edit team
POST /e/{eng}/report/targets/{list} team
GET /e/{eng}/report/attachments team
GET /e/{eng}/report/attachments/{name} team
POST /e/{eng}/report/attachments team
POST /e/{eng}/report/attachments/{name}/redact team
POST /e/{eng}/report/attachments/{name}/delete team
GET /e/{eng}/report/attachments/{name}/purge lead
POST /e/{eng}/report/attachments/{name}/purge lead
GET /e/{eng}/settings team
POST /e/{eng}/settings lead
POST /e/{eng}/settings/ai lead
POST /e/{eng}/settings/team manager
POST /e/{eng}/settings/team/remove manager
POST /e/{eng}/settings/team/role manager
POST /e/{eng}/archive lead
POST /e/{eng}/reopen lead
GET /e/{eng}/delete director
POST /e/{eng}/delete director
GET /e/{eng}/retest/new director
POST /e/{eng}/retest/new director
POST /e/{eng}/bulk team *
POST /e/{eng}/preview team

GET /e/{eng}/export team
POST /e/{eng}/export team *
GET /e/{eng}/export/download/{tok} team *
GET /e/{eng}/export/job/{tok} team *
GET /e/{eng}/export/preview team
GET /e/{eng}/export/brand.css team
POST /e/{eng}/export/history/{id}/retry team *
POST /e/{eng}/export/history/{id}/server team *
GET /e/{eng}/export/issue lead
POST /e/{eng}/export/issue lead
GET /e/{eng}/export/issued/{version} team
POST /e/{eng}/export/issued/{version}/remove lead
GET /e/{eng}/export/brands director
POST /e/{eng}/export/brands director
POST /e/{eng}/export/brands/delete director
GET /e/{eng}/export/brands/languages/{file} director
POST /e/{eng}/export/brands/languages director
POST /e/{eng}/export/brands/languages/delete director
GET /e/{eng}/export/setup director
POST /e/{eng}/export/setup director
POST /e/{eng}/export/setup/delete director

GET /e/{eng}/findings/new team
POST /e/{eng}/findings/new team
GET /e/{eng}/findings/new/dups team
GET /e/{eng}/findings/new/templates team
GET /e/{eng}/findings/new/preview team

GET /e/{eng}/f/{fid} team
GET /e/{eng}/f/{fid}/head team
GET /e/{eng}/f/{fid}/title/edit team *
POST /e/{eng}/f/{fid}/title team *
GET /e/{eng}/f/{fid}/s/{section} team
GET /e/{eng}/f/{fid}/s/{section}/edit team *
POST /e/{eng}/f/{fid}/s/{section} team *
GET /e/{eng}/f/{fid}/s/{section}/presence team
POST /e/{eng}/f/{fid}/s/{section}/presence team
POST /e/{eng}/f/{fid}/save-all team *
GET /e/{eng}/f/{fid}/cvss team
GET /e/{eng}/f/{fid}/cvss/edit team *
POST /e/{eng}/f/{fid}/cvss/calc team
POST /e/{eng}/f/{fid}/cvss team *
POST /e/{eng}/f/{fid}/severity team *
GET /e/{eng}/f/{fid}/details team
GET /e/{eng}/f/{fid}/details/edit team *
POST /e/{eng}/f/{fid}/details team *
GET /e/{eng}/f/{fid}/refs team
GET /e/{eng}/f/{fid}/refs/edit team *
POST /e/{eng}/f/{fid}/refs team *
GET /e/{eng}/f/{fid}/assets team
GET /e/{eng}/f/{fid}/assets/edit team *
POST /e/{eng}/f/{fid}/assets team *
GET /e/{eng}/f/{fid}/attachments team
GET /e/{eng}/f/{fid}/attachments/{name} team
POST /e/{eng}/f/{fid}/attachments team *
POST /e/{eng}/f/{fid}/attachments/{name}/redact team *
POST /e/{eng}/f/{fid}/attachments/{name}/delete team *
GET /e/{eng}/f/{fid}/attachments/{name}/purge lead
POST /e/{eng}/f/{fid}/attachments/{name}/purge lead
GET /e/{eng}/f/{fid}/chat team
POST /e/{eng}/f/{fid}/chat team
POST /e/{eng}/f/{fid}/chat/{thread}/hide team
POST /e/{eng}/f/{fid}/chat/{thread}/show team
POST /e/{eng}/f/{fid}/chat/{msg}/edit team *
POST /e/{eng}/f/{fid}/chat/{msg}/delete team *
GET /e/{eng}/f/{fid}/checks team
POST /e/{eng}/f/{fid}/checks team
POST /e/{eng}/f/{fid}/checks/retry team
POST /e/{eng}/f/{fid}/checks/fix team *
POST /e/{eng}/f/{fid}/checks/cancel team
POST /e/{eng}/f/{fid}/checks/dismiss team *
POST /e/{eng}/f/{fid}/checks/undismiss team *
GET /e/{eng}/f/{fid}/history team
POST /e/{eng}/f/{fid}/history/restore author
GET /e/{eng}/f/{fid}/from-template team
POST /e/{eng}/f/{fid}/from-template/use author
POST /e/{eng}/f/{fid}/from-template/dismiss author
GET /e/{eng}/f/{fid}/template team
POST /e/{eng}/f/{fid}/template team
GET /e/{eng}/f/{fid}/merge lead
POST /e/{eng}/f/{fid}/merge lead
GET /e/{eng}/f/{fid}/move lead
POST /e/{eng}/f/{fid}/move lead
GET /e/{eng}/f/{fid}/retest team
POST /e/{eng}/f/{fid}/retest team *
GET /e/{eng}/f/{fid}/workflow team
POST /e/{eng}/f/{fid}/action/{act} team *
POST /e/{eng}/f/{fid}/reviewers reviewer
POST /e/{eng}/f/{fid}/coauthors author
POST /e/{eng}/f/{fid}/finders author
POST /e/{eng}/f/{fid}/handover author
`

// mayUse are the accounts of whoFx that a word of whoMay lets in.
var mayUse = map[string][]string{
	"account":  {"out", "pen", "bob", "alice", "lena", "dirk", "ann"},
	"admin":    {"ann"},
	"creator":  {"dirk", "ann"},
	"team":     {"pen", "bob", "alice", "lena", "dirk", "ann"},
	"reviewer": {"bob", "alice", "lena", "dirk"},
	"author":   {"alice", "lena", "dirk"},
	"lead":     {"lena", "dirk"},
	"manager":  {"lena", "dirk", "ann"},
	"director": {"dirk"},
}

// route is a line of whoMay.
type route struct{ method, pattern, who string }

func whoMayRoutes(t *testing.T) []route {
	t.Helper()
	var rs []route
	for l := range strings.Lines(whoMay) {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		if len(f) < 3 || len(f) > 4 || mayUse[f[2]] == nil || len(f) == 4 && f[3] != "*" {
			t.Fatalf("a line of whoMay: %q", l)
		}
		rs = append(rs, route{f[0], f[1], f[2]})
	}
	return rs
}

// sourceRoutes are the patterns that the package's source registers behind
// the login. It reads this folder only: a package that registers addresses too
// has to be read here, or its new ones are missed.
func sourceRoutes(t *testing.T) []string {
	t.Helper()
	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	plain := regexp.MustCompile(`(?:private|mux)\.Handle(?:Func)?\("([A-Z]+ /[^"]*)"`)
	looped := regexp.MustCompile(`mux\.Handle(?:Func)?\("([A-Z]+ )"\+at\+"(/[^"]*)"`)
	every := regexp.MustCompile(`(?:private|mux)\.Handle(?:Func)?\(`)
	var out []string
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".go") || strings.HasSuffix(f.Name(), "_test.go") || f.Name() == "status.go" { // the status port's own
			continue
		}
		src, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		p, l := plain.FindAllStringSubmatch(string(src), -1), looped.FindAllStringSubmatch(string(src), -1)
		if n := len(every.FindAllString(string(src), -1)); n != len(p)+len(l) {
			t.Errorf("%s registers %d addresses, %d are read", f.Name(), n, len(p)+len(l))
		}
		for _, m := range p {
			out = append(out, m[1])
		}
		for _, m := range l {
			for _, at := range []string{"/e/{eng}/f/{fid}", "/templates/{slug}"} {
				out = append(out, m[1]+at+m[2])
			}
		}
	}
	return out
}

// whoFx is a server with an account of each kind: out is a pentester who is
// not on acme's team; pen, bob (a reviewer), alice (the author) and lena (a
// lead) are; dirk directs, and ann is an admin and no director.
func whoFx(t *testing.T) *env {
	t.Helper()
	e := setup(t)
	for _, u := range []config.User{{Username: "out", Role: "pentester"}, {Username: "pen", Role: "pentester"}, {Username: "lena", Role: "pentester"},
		{Username: "dirk", Role: "director"}, {Username: "ann", Role: "pentester", IsAdmin: true}} {
		e.addUser(t, u)
	}
	if err := e.srv.Store.DB().AddMembers("acme", "pen", "lena"); err != nil {
		t.Fatal(err)
	}
	// beta is where a finding of acme can be moved to
	e.newEng(t, "beta", "lena")
	for _, eng := range []string{"acme", "beta"} {
		e.teamRole(t, eng, "lena", store.MemberLead)
	}
	e.srv.Export = &export.Runner{Dir: filepath.Join(e.dir, ".yars", "exporters")}
	return e
}

// refusal is the status of a refused request. A button of the workflow bar
// answers one with the finding's page, which says why: that is a 403 here.
func (e *env) refusal(t *testing.T, user, method, path string, form url.Values) int {
	t.Helper()
	rec := e.do(t, user, method, path, form, nil)
	if rec.Code == http.StatusSeeOther && rec.Header().Get("Location") == fshort &&
		strings.Contains(e.do(t, user, "GET", fshort, nil, nil).Body.String(), " a director or a lead can ") {
		return http.StatusForbidden
	}
	return rec.Code
}

var (
	// whoPath fills a pattern with things that are there
	whoPath = strings.NewReplacer("{$}", "", "{eng}", "acme", "{fid}", "F-001", "/s/{section}", "/s/Impact", "{act}", "submit",
		"/users/{name}", "/users/bob", "{name}", "shot.png", "{list}", "in", "{chapter}", "info", "{page}", "git", "{service}", "jira")
	whoRest = regexp.MustCompile(`\{[^}]*\}`)
)

func (r route) path() string {
	p := whoRest.ReplaceAllString(whoPath.Replace(r.pattern), "1")
	if p == "/events" {
		p += "?eng=acme"
	}
	return p
}

// whoMay has every address of the source, and no other.
func TestWhoMayIsComplete(t *testing.T) {
	var listed []string
	for _, r := range whoMayRoutes(t) {
		listed = append(listed, r.method+" "+r.pattern)
	}
	src := sourceRoutes(t)
	for _, p := range src {
		if !slices.Contains(listed, p) {
			t.Errorf("whoMay does not say who may use %s", p)
		}
	}
	for i, p := range listed {
		if !slices.Contains(src, p) || slices.Contains(listed[:i], p) {
			t.Errorf("whoMay has %s, which is gone or there twice", p)
		}
	}
}

// Whoever whoMay does not name is refused at every address: without a
// session by the login, off the team as if the engagement did not exist, on it
// with 403. Nothing changes by it.
func TestWhoMay(t *testing.T) {
	e := whoFx(t)
	head, audit := e.lastCommit(t), len(auditRows(t, e))
	for _, r := range whoMayRoutes(t) {
		var form url.Values
		if r.method == "POST" {
			form = url.Values{"user": {"out"}} // the team's form is read before the right to it
		}
		if rec := e.do(t, "", r.method, r.path(), form, nil); rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/login") {
			t.Errorf("%s %s without a session: %d", r.method, r.pattern, rec.Code)
		}
		ofTeam := strings.HasPrefix(r.pattern, "/e/") || r.pattern == "/events"
		for _, u := range mayUse["account"] {
			if slices.Contains(mayUse[r.who], u) {
				continue
			}
			want := http.StatusForbidden
			if ofTeam && u == "out" {
				want = http.StatusNotFound
			}
			paths := []string{r.path()}
			if ofTeam && u == "out" && r.pattern != "/events" { // written another way
				paths = append(paths, "/%65/%61cme"+strings.TrimPrefix(r.path(), "/e/acme"))
			}
			for _, p := range paths {
				if code := e.refusal(t, u, r.method, p, form); code != want {
					t.Errorf("%s %s by %s: %d, want %d (%s)", r.method, p, u, code, want, r.who)
				}
			}
		}
	}
	if e.lastCommit(t) != head {
		t.Error("a refused request made a commit")
	}
	if n := len(auditRows(t, e)); n != audit {
		t.Errorf("refused requests left %d rows in the audit log", n-audit)
	}
}

func auditRows(t *testing.T, e *env) []string {
	t.Helper()
	l, err := e.srv.Store.DB().AuditLog(500)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range l {
		out = append(out, a.Action)
	}
	return out
}

// Whoever whoMay names is not refused: every page and part of a page opens or
// says that the thing itself is not there.
func TestWhoMayOpens(t *testing.T) {
	e := whoFx(t)
	for _, r := range whoMayRoutes(t) {
		if r.method != "GET" || r.pattern == "/events" || r.pattern == "/e/{eng}/delete" { // a stream does not end; Delete is below
			continue
		}
		for _, u := range mayUse[r.who] {
			if rec := e.do(t, u, "GET", r.path(), nil, nil); rec.Code == http.StatusForbidden || rec.Code >= 500 {
				t.Errorf("GET %s by %s: %d %s", r.pattern, u, rec.Code, strings.TrimSpace(rec.Body.String()))
			}
		}
	}
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(t, "dirk", "GET", "/e/acme/delete", nil, nil); rec.Code != 200 {
		t.Errorf("Delete of an archived engagement: %d", rec.Code)
	}
}
