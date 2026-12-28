package web

import (
	"bytes"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/testgit"
)

// mainCommit formats the newest commit of the main repo.
func (e *env) mainCommit(t *testing.T) string {
	t.Helper()
	return testgit.Run(t, e.dir, "log", "-1", "--format=%an|%s")
}

func (e *env) ruleFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.dir, ".yars", "rules", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// bench posts the test bench's form as dora: one rule on acme's finding
// dir, or with all on every finding of acme.
func (e *env) bench(t *testing.T, rule, dir string, all bool) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{"rule": {rule}, "eng": {"acme"}, "fid": {dir}}
	if all {
		form.Set("all", "1")
	}
	return e.do(t, "dora", "POST", "/admin/rules/bench", form, nil)
}

// upload posts a multipart form with one file field "script".
func (e *env) upload(t *testing.T, user, path string, fields map[string]string, name, body string) *httptest.ResponseRecorder {
	t.Helper()
	return e.postFile(t, user, path, fields, "script", name, []byte(body))
}

func TestAdminDirectorsOnly(t *testing.T) {
	e := setupSerial(t)
	e.rules(t, styleRules, nil)
	for _, u := range []string{"alice", "bob"} {
		for _, r := range []struct{ method, path string }{
			{"GET", "/admin"}, {"GET", "/admin/rules"}, {"POST", "/admin/rules/bench"},
			{"GET", "/admin/rules/bench/findings?eng=acme"}, {"POST", "/admin/rules/save"}, {"POST", "/admin/rules/toggle"}, {"POST", "/admin/rules/delete"},
		} {
			if rec := e.do(t, u, r.method, r.path, url.Values{"id": {"title-word"}}, nil); rec.Code != http.StatusForbidden {
				t.Errorf("%s %s %s: %d", u, r.method, r.path, rec.Code)
			}
		}
		if b := e.do(t, u, "GET", "/e/acme", nil, nil).Body.String(); strings.Contains(b, `href="/admin"`) {
			t.Errorf("%s sees the Admin nav item", u)
		}
	}
	if rec := e.do(t, "dora", "GET", "/admin", nil, nil); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/admin/users" {
		t.Fatalf("/admin: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	b := e.do(t, "dora", "GET", "/e/acme", nil, nil).Body.String()
	if !strings.Contains(b, `<a class="" href="/admin">Admin</a>`) {
		t.Fatalf("no Admin nav item for the director:\n%s", b)
	}
}

func TestAdminRulesPage(t *testing.T) {
	e := setupSerial(t)
	e.rules(t, styleRules, map[string]string{"check.sh": "cat >/dev/null; echo '[]'\n"})
	rec := e.do(t, "dora", "GET", "/admin/rules", nil, nil)
	b := rec.Body.String()
	if rec.Code != 200 {
		t.Fatalf("%d\n%s", rec.Code, b)
	}
	// exactly one active top-nav item: Admin
	nav := b[strings.Index(b, `<nav class="nav">`):]
	nav = nav[:strings.Index(nav, "</nav>")]
	if strings.Count(nav, `class="on"`) != 1 || !strings.Contains(nav, `<a class="on" href="/admin">Admin</a>`) {
		t.Fatalf("nav:\n%s", nav)
	}
	if strings.Contains(b, ` style="`) || strings.Contains(b, "<style") {
		t.Fatal("inline styles")
	}
	// the tab list keeps a slot for every admin area, built or not
	if n := len(regexp.MustCompile(`class="atab[ "]`).FindAllString(b, -1)); n != len(adminTabs) {
		t.Fatalf("%d tab slots", n)
	}
	if !strings.Contains(b, `<a class="atab on" href="/admin/rules">Rules · `) {
		t.Fatal("Rules tab")
	}
	for _, want := range []string{"<thead>", ">Rule<", ">Kind<", ">Applies to<", ">Level<", ">On<",
		"title-word", "Avoid the word injection", `class="tag kind-pattern"`, `class="tag kind-script"`, `class="tag lvl-error"`, `class="tag lvl-warning"`,
		`href="/admin/rules?edit=title-word"`, `class="btn primary sm w128" href="/admin/rules?new=1"`} {
		if !strings.Contains(b, want) {
			t.Fatalf("rules page lacks %s:\n%s", want, b)
		}
	}
	// the editor for one rule, the bench beside it
	ed := e.do(t, "dora", "GET", "/admin/rules?edit=title-word", nil, nil).Body.String()
	for _, want := range []string{`name="old" value="title-word"`, `name="pattern"`, `value="injection"`, `name="kind" value="pattern" checked`,
		`<option value="title" selected>`, `class="btn save sm w128">Save</button>`, `class="btn danger sm w112"`, `id="bench"`, `<option value="acme" selected>`, `value="` + fdir + `"`} {
		if !strings.Contains(ed, want) {
			t.Fatalf("editor lacks %s:\n%s", want, ed)
		}
	}
	// a new rule has no Delete, but its place stays
	nw := e.do(t, "dora", "GET", "/admin/rules?new=1", nil, nil).Body.String()
	if strings.Contains(nw, `class="btn danger sm w112"`) || !strings.Contains(nw, `<span class="slot w112"></span>`) {
		t.Fatalf("new rule footer:\n%s", nw)
	}
	for _, c := range []string{"table-cells-no-backticks", "cvss-explained", "not-empty"} {
		if !strings.Contains(nw, `name="check" value="`+c+`"`) {
			t.Fatalf("built-in %s missing", c)
		}
	}
}

func TestAdminRuleInvalidRegex(t *testing.T) {
	e := setupSerial(t)
	e.rules(t, styleRules, nil)
	before := e.ruleFile(t, "style.yaml")
	form := url.Values{"old": {"title-word"}, "id": {"title-word"}, "kind": {"pattern"}, "level": {"error"}, "target": {"title"},
		"mode": {"forbid"}, "pattern": {"(["}, "message": {"m"}}
	rec := e.do(t, "dora", "POST", "/admin/rules/save", form, nil)
	b := rec.Body.String()
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("%d\n%s", rec.Code, b)
	}
	if !regexp.MustCompile(`name="pattern"[^>]*aria-invalid="true"`).MatchString(b) || !strings.Contains(b, "missing closing ]") {
		t.Fatalf("no inline field error:\n%s", b)
	}
	if !strings.Contains(b, `value="(["`) {
		t.Fatal("typed pattern lost")
	}
	if e.ruleFile(t, "style.yaml") != before {
		t.Fatal("file changed")
	}
	// a duplicate id is a field error too
	form = url.Values{"id": {"scripted"}, "kind": {"pattern"}, "level": {"error"}, "target": {"title"}, "mode": {"forbid"}, "pattern": {"x"}}
	if rec := e.do(t, "dora", "POST", "/admin/rules/save", form, nil); rec.Code != http.StatusBadRequest || !regexp.MustCompile(`name="id"[^>]*aria-invalid="true"`).MatchString(rec.Body.String()) {
		t.Fatalf("duplicate id %d:\n%s", rec.Code, rec.Body.String())
	}
}

// The boxes under a pattern stand in one line, which is all the height their
// row has: one that wraps lies under the message of a refused pattern.
func TestAdminRulePatternBoxesInOneLine(t *testing.T) {
	e := setupSerial(t)
	e.rules(t, styleRules, nil)
	row := between(e.do(t, "dora", "GET", "/admin/rules?new=1", nil, nil).Body.String(), `<div class="regexopts">`, "</div>")
	styleSheet(t).want(t, ".regexopts", fmt.Sprintf("grid-template-columns: repeat(%d, auto)", strings.Count(row, "<label")))
}

// A refusal in a panel's foot has two lines, which fit beside the buttons: in
// the narrow editors one line cuts off what the sentence is about.
func TestFootMessageHasTwoLines(t *testing.T) {
	styleSheet(t).want(t, ".pfoot .pstate", "display: -webkit-box", "-webkit-line-clamp: 2", "white-space: normal", "line-height: 16px",
		// at the right by its box: a line of text at the right can lose its "…"
		"flex: 0 1 auto", "margin-left: auto", "text-align: left")
}

// The first refused field of the editor has the focus, which brings it into
// view: the editor is below the table, however long that is. A refusal about no
// field has it itself: with the focus on Save the next Enter would write.
func TestAdminRuleRefusedFieldHasTheFocus(t *testing.T) {
	e := setupSerial(t)
	e.rules(t, styleRules, map[string]string{"check.sh": emptyScript})
	focus := regexp.MustCompile(`<(\w+)[^>]*? autofocus[^>]*>`)
	for _, c := range []struct {
		form url.Values
		want string
	}{
		{url.Values{"id": {"a b"}, "kind": {"pattern"}, "pattern": {"(["}}, `<input class="monoin" name="id" `},
		{url.Values{"id": {"new"}, "kind": {"pattern"}, "pattern": {"(["}, "engagements": {"nope"}}, `<input class="monoin" name="pattern" `},
		{url.Values{"id": {"new"}, "kind": {"builtin"}}, `<input type="radio" name="check" value="table-cells-no-backticks"`},
		{url.Values{"id": {"new"}, "kind": {"script"}}, `<input type="file" name="script" `},
		{url.Values{"id": {"new"}, "kind": {"ai"}}, `<textarea name="ai" `},
		{url.Values{"id": {"new"}, "kind": {"pattern"}, "pattern": {"x"}, "engagements": {"nope"}}, `<input class="monoin" name="engagements" `},
		{url.Values{"id": {"title-word"}, "old": {"title-word"}, "base": {"another"}, "kind": {"pattern"}, "pattern": {"x"}}, `<span class="pstate error" `},
	} {
		c.form.Set("level", "error")
		b := e.do(t, "dora", "POST", "/admin/rules/save", c.form, nil).Body.String()
		if got := focus.FindAllString(b, -1); len(got) != 1 || !strings.HasPrefix(got[0], c.want) {
			t.Errorf("%v: the focus is on %q, want %s", c.form, got, c.want)
		}
	}
	// the two other forms of the page
	b := e.do(t, "dora", "POST", "/admin/rules/max-running", url.Values{"max_running": {"0"}}, nil).Body.String()
	if got := focus.FindAllString(b, -1); len(got) != 1 || !strings.Contains(got[0], ` name="max_running" `) {
		t.Errorf("check runs at once: the focus is on %q", got)
	}
	b = e.uploadFile(t, "dora", "/admin/rules/import", "pack", "p.yaml", []byte("note: x\n")).Body.String()
	if got := focus.FindAllString(b, -1); len(got) != 1 || !strings.Contains(got[0], ` name="pack" `) {
		t.Errorf("the pack: the focus is on %q", got)
	}
	for _, path := range []string{"/admin/rules", "/admin/rules?edit=title-word"} {
		if b := e.do(t, "dora", "GET", path, nil, nil).Body.String(); strings.Contains(b, "autofocus") {
			t.Errorf("%s: something has the focus before anything is refused", path)
		}
	}
}

// The row of a rule that is off is there to be read: it has the colour of
// muted text, not the fainter one of a button that does not apply.
func TestAdminRuleOffIsReadable(t *testing.T) {
	css := styleSheet(t)
	for _, sel := range []string{".ruletable tr.off td", ".ruletable tr.off .rulemsg", ".ruletable tr.off .tag"} {
		css.want(t, sel, "color: var(--muted)")
	}
}

func TestAdminRuleSave(t *testing.T) {
	e := setupSerial(t)
	e.rules(t, styleRules, map[string]string{"check.sh": "cat >/dev/null; echo '[]'\n"})
	form := url.Values{"id": {"no-todo"}, "kind": {"pattern"}, "level": {"warning"}, "target": {"sections"},
		"mode": {"forbid"}, "pattern": {"todo"}, "icase": {"1"}, "message": {"No TODO left"}}
	rec := e.do(t, "dora", "POST", "/admin/rules/save", form, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/admin/rules?edit=no-todo" {
		t.Fatalf("%d %s\n%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	if got := e.mainCommit(t); got != "dora|rules: save no-todo" {
		t.Fatalf("commit %q", got)
	}
	if f := e.ruleFile(t, "no-todo.yaml"); !strings.Contains(f, "regex_forbid: (?i)todo") || !strings.Contains(f, "level: warning") {
		t.Fatalf("file:\n%s", f)
	}
	r, ok := e.srv.Rules.Rule("no-todo")
	if !ok || r.Target != "sections" || r.Message != "No TODO left" {
		t.Fatalf("engine: %+v %v", r, ok)
	}
	// case-insensitive patterns come back as the Aa box
	ed := e.do(t, "dora", "GET", "/admin/rules?edit=no-todo", nil, nil).Body.String()
	if !strings.Contains(ed, `value="todo"`) || !strings.Contains(ed, `name="icase" value="1" checked`) {
		t.Fatalf("editor:\n%s", ed)
	}
	// editing a rule in a shared file keeps the others
	form = url.Values{"old": {"title-word"}, "id": {"title-word"}, "kind": {"builtin"}, "check": {"not-empty"}, "level": {"error"},
		"target": {"section:Impact"}, "message": {"Impact needed"}}
	if rec := e.do(t, "dora", "POST", "/admin/rules/save", form, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("%d\n%s", rec.Code, rec.Body.String())
	}
	f := e.ruleFile(t, "style.yaml")
	if !strings.Contains(f, "check: not-empty") || strings.Contains(f, "regex_forbid") || !strings.Contains(f, "id: scripted") {
		t.Fatalf("style.yaml:\n%s", f)
	}
	if r, _ := e.srv.Rules.Rule("title-word"); r.Check != "not-empty" || r.Target != "section:Impact" {
		t.Fatalf("engine: %+v", r)
	}
	// delete
	if rec := e.do(t, "dora", "POST", "/admin/rules/delete", url.Values{"id": {"no-todo"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete %d", rec.Code)
	}
	if _, ok := e.srv.Rules.Rule("no-todo"); ok || e.mainCommit(t) != "dora|rules: delete no-todo" {
		t.Fatal("not deleted")
	}
}

func TestAdminRuleScriptUpload(t *testing.T) {
	e := setupSerial(t)
	e.rules(t, styleRules, map[string]string{"check.sh": "cat >/dev/null; echo '[]'\n"})
	fields := map[string]string{"id": "evidence", "kind": "script", "level": "warning", "target": ""}
	if rec := e.upload(t, "dora", "/admin/rules/save", fields, "", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("no file: %d", rec.Code)
	}
	rec := e.upload(t, "dora", "/admin/rules/save", fields, "evidence.sh", "#!/bin/sh\ncat >/dev/null\necho '[{\"message\":\"no screenshot\"}]'\n")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("%d\n%s", rec.Code, rec.Body.String())
	}
	out := testgit.Run(t, e.dir, "ls-files", "-s", ".yars/rules/evidence.sh", ".yars/rules/evidence.yaml")
	if !strings.Contains(out, "100755") || !strings.Contains(out, "evidence.yaml") {
		t.Fatalf("committed: %s", out)
	}
	r, ok := e.srv.Rules.Rule("evidence")
	if !ok || r.Script != "evidence.sh" {
		t.Fatalf("engine %+v", r)
	}
	b := e.bench(t, "evidence", fdir, false).Body.String()
	if !strings.Contains(b, "no screenshot") {
		t.Fatalf("bench:\n%s", b)
	}
	// editing without a new file keeps the script
	if rec := e.upload(t, "dora", "/admin/rules/save", map[string]string{"old": "evidence", "id": "evidence", "kind": "script", "level": "error", "message": "Screenshots"}, "", ""); rec.Code != http.StatusSeeOther {
		t.Fatalf("edit %d\n%s", rec.Code, rec.Body.String())
	}
	if r, _ := e.srv.Rules.Rule("evidence"); r.Script != "evidence.sh" || r.Level != "error" {
		t.Fatalf("engine %+v", r)
	}
	// a script name that would leave the rules folder is refused
	if rec := e.upload(t, "dora", "/admin/rules/save", map[string]string{"id": "x", "kind": "script", "level": "error"}, "..", "x"); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad name: %d", rec.Code)
	}
}

// An uploaded script takes the place of the rule's own script only. Any other
// file of that name in the rules folder stays, another rule's script and a file
// that a script calls: the save is refused in the Script field. The same file
// again is no change, and two rules can share it.
func TestAdminRuleUploadKeepsOtherFiles(t *testing.T) {
	e := setupSerial(t)
	e.rules(t, "- id: secrets\n  script: check.sh\n", map[string]string{"check.sh": "cat >/dev/null; ./words.sh\n", "words.sh": "echo '[{\"message\":\"a secret\"}]'\n"})
	secrets := e.ruleFile(t, "check.sh")
	style := map[string]string{"id": "style", "kind": "script", "level": "warning"}
	const none = "#!/bin/sh\ncat >/dev/null\necho '[]'\n"
	for file, want := range map[string]string{"check.sh": "check.sh is the script of the rule secrets", "words.sh": "words.sh is in the rules folder already"} {
		rec := e.upload(t, "dora", "/admin/rules/save", style, file, none)
		if b := rec.Body.String(); rec.Code != http.StatusBadRequest || !strings.Contains(b, `<span class="ferr" title="`+want+`">`) {
			t.Errorf("%s: %d, want %q:\n%s", file, rec.Code, want, between(b, "<span>Script</span>", "</div>\n    </div>"))
		}
		if b := e.bench(t, "secrets", fdir, false).Body.String(); !strings.Contains(b, "a secret") {
			t.Errorf("%s: the rule secrets finds something else now:\n%s", file, b)
		}
	}
	if _, ok := e.srv.Rules.Rule("style"); ok {
		t.Fatal("a refused save made the rule")
	}
	// the same file, and then the rule's own: it replaces that one
	if rec := e.upload(t, "dora", "/admin/rules/save", style, "check.sh", secrets); rec.Code != http.StatusSeeOther {
		t.Fatalf("the same file: %d", rec.Code)
	}
	style["old"] = "style"
	if rec := e.upload(t, "dora", "/admin/rules/save", style, "words.sh", none); rec.Code != http.StatusBadRequest {
		t.Errorf("another file's name in an edit: %d", rec.Code)
	}
	for _, body := range []string{none, none + "# again\n"} {
		if rec := e.upload(t, "dora", "/admin/rules/save", style, "style.sh", body); rec.Code != http.StatusSeeOther || e.ruleFile(t, "style.sh") != body {
			t.Fatalf("the rule's own file: %d", rec.Code)
		}
	}
	if e.ruleFile(t, "check.sh") != secrets {
		t.Error("check.sh is another file")
	}
}

// A script over the limit is refused in the Script field, whatever its size,
// and what was typed is still there, in the fields after the file too. Only
// past what the server reads of a form are those left as they were.
func TestAdminRuleUploadTooLarge(t *testing.T) {
	e := setupSerial(t)
	e.rules(t, styleRules, nil)
	for _, c := range []struct {
		size, code int
		message    string
	}{{maxScript, http.StatusSeeOther, ""}, {maxScript + 1, 400, "typed by hand"}, {2*maxScript + 100, 400, "typed by hand"}, {maxRuleForm, 400, ""}} {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		for _, f := range [][2]string{{"id", "big-script"}, {"kind", "script"}, {"target", "title"}, {"level", "warning"}} { // in the order of the page
			mw.WriteField(f[0], f[1])
		}
		fw, _ := mw.CreateFormFile("script", "big.sh")
		fw.Write(bytes.Repeat([]byte("#"), c.size))
		mw.WriteField("message", "typed by hand")
		mw.Close()
		req := httptest.NewRequest("POST", "/admin/rules/save", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: e.toks["dora"]})
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		b := rec.Body.String()
		if rec.Code != c.code {
			t.Errorf("%d bytes: %d, want %d", c.size, rec.Code, c.code)
		}
		if c.code == http.StatusSeeOther {
			e.do(t, "dora", "POST", "/admin/rules/delete", url.Values{"id": {"big-script"}}, nil)
			continue
		}
		for _, want := range []string{`<span class="ferr" title="file too large">`, `name="id" value="big-script"`, `name="kind" value="script" checked`, `name="level" value="warning" checked`,
			`<option value="title" selected>`, `name="message" value="` + c.message + `"`} {
			if !strings.Contains(b, want) {
				t.Errorf("%d bytes: the page has no %s", c.size, want)
			}
		}
		if _, ok := e.srv.Rules.Rule("big-script"); ok || e.rulesHas("big.sh") {
			t.Errorf("%d bytes: something was written", c.size)
		}
	}
	// a form that breaks off is no empty form
	req := httptest.NewRequest("POST", "/admin/rules/save", strings.NewReader("--x\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\ncut"))
	req.Header.Set("Content-Type", "multipart/form-data; boundary=x")
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: e.toks["dora"]})
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "the form could not be read") {
		t.Errorf("a form that breaks off: %d %.200s", rec.Code, rec.Body)
	}
}

// The editor of a rule that somebody saved meanwhile does not put the older
// rule back: the save is refused once, with what was typed still there, and the
// next one is on top of the rule as it is. Turning the rule off or on is no
// such change, a new script is.
func TestAdminRuleSaveFromAnOldPage(t *testing.T) {
	e := setupSerial(t)
	e.rules(t, styleRules, map[string]string{"check.sh": emptyScript})
	base := func(id string) string {
		t.Helper()
		_, b, _ := strings.Cut(e.do(t, "dora", "GET", "/admin/rules?edit="+id, nil, nil).Body.String(), `<input type="hidden" name="base" value="`)
		b, _, _ = strings.Cut(b, `"`)
		return b
	}
	form := func(base, msg, level string) url.Values {
		return url.Values{"old": {"title-word"}, "base": {base}, "id": {"title-word"}, "kind": {"pattern"}, "target": {"title"}, "level": {level},
			"mode": {"forbid"}, "pattern": {"injection"}, "message": {msg}}
	}
	const said = `>The rule changed since you read it</span>`
	was := base("title-word")
	e.do(t, "dora", "POST", "/admin/rules/toggle", url.Values{"id": {"title-word"}, "on": {"0"}}, nil)
	e.saveRule(t, form(was, "Write SQLi", "error"))
	rec := e.do(t, "dora", "POST", "/admin/rules/save", form(was, "Avoid it", "warning"), nil)
	b := rec.Body.String()
	if rec.Code != http.StatusConflict || !strings.Contains(b, said) || !strings.Contains(b, `name="message" value="Avoid it"`) {
		t.Fatalf("the older page: %d\n%s", rec.Code, between(b, `<form class="panel compact ruleform"`, "</form>"))
	}
	if r := mustRule(t, e, "title-word"); r.Message != "Write SQLi" || r.Level != "error" || r.On() {
		t.Errorf("a refused save wrote %+v", r)
	}
	now := base("title-word")
	if now == was || !strings.Contains(b, `name="base" value="`+now+`"`) {
		t.Errorf("the refused page is not on top of the rule as it is: %s", now)
	}
	e.saveRule(t, form(now, "Avoid it", "warning"))
	if r := mustRule(t, e, "title-word"); r.Message != "Avoid it" || r.Level != "warning" || r.On() {
		t.Errorf("the save after it wrote %+v", r)
	}

	// another script of the same name
	fields := map[string]string{"old": "scripted", "base": base("scripted"), "id": "scripted", "kind": "script", "level": "warning"}
	if rec := e.upload(t, "dora", "/admin/rules/save", fields, "check.sh", "#!/bin/sh\n"+emptyScript+"# 2\n"); rec.Code != http.StatusSeeOther {
		t.Fatalf("upload %d", rec.Code)
	}
	fields["message"] = "" // as the first save left it: only the script is new
	if rec := e.upload(t, "dora", "/admin/rules/save", fields, "check.sh", "#!/bin/sh\n"+emptyScript+"# 3\n"); rec.Code != http.StatusConflict || !strings.HasSuffix(e.ruleFile(t, "check.sh"), "# 2\n") {
		t.Errorf("an upload from the older page: %d", rec.Code)
	}
}

func TestAdminRuleToggle(t *testing.T) {
	e := setupSerial(t)
	e.rules(t, styleRules, nil)
	rec := e.do(t, "dora", "POST", "/admin/rules/toggle", url.Values{"id": {"title-word"}, "on": {"0"}}, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("%d\n%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(e.ruleFile(t, "style.yaml"), "enabled: false") || e.mainCommit(t) != "dora|rules: disable title-word" {
		t.Fatalf("file/commit:\n%s", e.ruleFile(t, "style.yaml"))
	}
	if r, _ := e.srv.Rules.Rule("title-word"); r.On() {
		t.Fatal("still on")
	}
	b := e.do(t, "dora", "GET", "/admin/rules", nil, nil).Body.String()
	if !strings.Contains(b, `<tr class="off" data-rowkeys>`) || !strings.Contains(b, `<button class="toggle" role="switch" aria-checked="false" aria-label="Enabled"`) {
		t.Fatalf("row:\n%s", b)
	}
	// the finding's gate no longer sees the disabled rule
	if fb := e.do(t, "alice", "GET", fpath, nil, nil).Body.String(); strings.Contains(fb, "Avoid the word injection") {
		t.Fatal("disabled rule still runs")
	}
	e.do(t, "dora", "POST", "/admin/rules/toggle", url.Values{"id": {"title-word"}, "on": {"1"}}, nil)
	if r, _ := e.srv.Rules.Rule("title-word"); !r.On() || strings.Contains(e.ruleFile(t, "style.yaml"), "enabled") {
		t.Fatal("not back on")
	}
	if e.mainCommit(t) != "dora|rules: enable title-word" {
		t.Fatal("commit")
	}
}

func TestAdminRuleBench(t *testing.T) {
	e := setupSerial(t)
	e.rules(t, styleRules, map[string]string{"check.sh": "cat >/dev/null; echo '[]'\n"})
	f := e.do(t, "dora", "GET", "/admin/rules/bench/findings?eng=acme", nil, nil).Body.String()
	if !strings.Contains(f, `id="bench-fid"`) || !strings.Contains(f, `value="`+fdir+`"`) {
		t.Fatalf("findings select:\n%s", f)
	}
	rec := e.bench(t, "title-word", fdir, false)
	b := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(b, `id="bench-out"`) || !strings.Contains(b, "Avoid the word injection") || !strings.Contains(b, "<code>injection</code>") {
		t.Fatalf("%d\n%s", rec.Code, b)
	}
	if !strings.Contains(b, "<thead>") || !strings.Contains(b, `<span class="badge">1</span>`) || strings.Contains(b, ` style="`) {
		t.Fatalf("bench output:\n%s", b)
	}
	// nothing is stored: no check run, no chat
	st, err := e.srv.Store.CheckStatus("acme", fdir)
	if err != nil || st.HasRun {
		t.Fatalf("stored a run: %+v %v", st, err)
	}
	if msgs, _ := e.srv.Store.Chat("acme", fdir); len(msgs) != 0 {
		t.Fatalf("chat %+v", msgs)
	}
	// a rule with no hits shows a black 0
	if b := e.bench(t, "scripted", fdir, false).Body.String(); !strings.Contains(b, `<span class="badge0">0</span>`) {
		t.Fatalf("no hits:\n%s", b)
	}
	if rec := e.bench(t, "nope", fdir, false); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown rule %d", rec.Code)
	}
}

// The bench counts as a Check does: the same wording again in one place is one
// result, and the row that counts the rest stands for its number. A rule that
// could not run is still a row and no 0.
func TestAdminRuleBenchCountsAsACheck(t *testing.T) {
	e := setupSerial(t)
	e.rules(t, "- id: no-foo\n  target: section:Impact\n  regex_forbid: foo\n- id: no-w\n  target: section:Impact\n  regex_forbid: 'w\\d\\d'\n- id: broken\n  script: broken.sh\n",
		map[string]string{"broken.sh": "exit 3\n"})
	text := "foo and foo and foo"
	for i := range 25 {
		text += fmt.Sprintf(" w%02d", i+10)
	}
	e.checkImpact(t, text)
	st, err := e.srv.Store.CheckStatus("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	steps := map[string]int{}
	for _, x := range st.Steps {
		steps[x.Rule] = x.Hits
	}
	if steps["no-foo"] != 1 || steps["no-w"] != 25 || steps["broken"] != 0 {
		t.Fatalf("the check's hits: %v", steps)
	}
	for rule, want := range map[string]struct{ hits, rows int }{"no-foo": {1, 1}, "no-w": {25, 21}, "broken": {1, 1}} {
		if b := e.bench(t, rule, fdir, false).Body.String(); !strings.Contains(b, fmt.Sprintf(`<span class="badge">%d</span>`, want.hits)) || strings.Count(b, `<span class="tag lvl-`) != want.rows {
			t.Errorf("%s on the finding, want %d hits in %d rows:\n%.600s", rule, want.hits, want.rows, b)
		}
		if b := e.bench(t, rule, fdir, true).Body.String(); !strings.Contains(b, plural(want.hits, "hit")+" in 1 of ") {
			t.Errorf("%s on the engagement, want %d hits: %s", rule, want.hits, between(b, `<span class="benchsum`, "</span>"))
		}
	}
}

// Run on engagement: every finding of the engagement, its hits and first
// quote, and a false-positive mark for the rows with hits.
func TestAdminRuleBenchEngagement(t *testing.T) {
	e := setupSerial(t)
	e.rules(t, styleRules, map[string]string{"check.sh": "cat >/dev/null; echo '[]'\n"})
	if _, err := e.srv.Store.CreateFinding("acme", "Missing HSTS header", gitrepo.Author{Name: "alice"}); err != nil {
		t.Fatal(err)
	}
	page := e.do(t, "dora", "GET", "/admin/rules", nil, nil).Body.String()
	if !regexp.MustCompile(`<button class="btn save sm w176" name="all" value="1"[^>]*>Run on engagement</button>`).MatchString(page) {
		t.Fatalf("no Run on engagement:\n%s", page)
	}
	rec := e.bench(t, "title-word", fdir, true)
	b := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(b, "1 hit in 1 of 2 findings") {
		t.Fatalf("%d\n%s", rec.Code, b)
	}
	for _, want := range []string{"<thead>", ">ID</th>", ">Finding</th>", ">Hits</th>", ">Quote</th>", ">False pos.</th>", "SQL injection", "Missing HSTS header", "<code>injection</code>", "data-fp-count"} {
		if !strings.Contains(b, want) {
			t.Fatalf("missing %q:\n%s", want, b)
		}
	}
	if n := strings.Count(b, "data-fp "); n != 1 {
		t.Fatalf("false-positive marks %d:\n%s", n, b)
	}
	if strings.Contains(b, ` style="`) {
		t.Fatal("inline style")
	}
}
