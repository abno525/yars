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

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

var hiddenRe = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)

// useForm is what the Use button of a section posts, as Compare b has it.
func useForm(t *testing.T, b, section string) url.Values {
	t.Helper()
	v := url.Values{}
	for _, m := range hiddenRe.FindAllStringSubmatch(partRow(t, b, section), -1) {
		v.Set(m[1], m[2])
	}
	if v.Get("commit") == "" || v.Get("base") == "" || v.Get("section") != section {
		t.Fatalf("the form of %s: %v", section, v)
	}
	return v
}

// but is v with one field changed ("": left out).
func but(v url.Values, field, val string) url.Values {
	out := url.Values{}
	for k, x := range v {
		out[k] = slices.Clone(x)
	}
	out.Del(field)
	if val != "" {
		out.Set(field, val)
	}
	return out
}

// used presses Use as user, which goes back to Compare.
func (e *env) used(t *testing.T, user string, form url.Values) {
	t.Helper()
	rec := e.do(t, user, "POST", cmpURL+"/use", form, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != cmpURL {
		t.Fatalf("Use as %s: %d %q\n%s", user, rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
}

// sectionOf is a section of F-002 now.
func (e *env) sectionOf(t *testing.T, ref store.FindingRef, section string) string {
	t.Helper()
	now, err := e.srv.Store.Finding(ref.EngID, ref.Dir)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := now.F.Section(section)
	return strings.TrimSpace(body)
}

// Use writes the template's text over the section, in one commit of the
// account, and nothing else.
func TestUseTemplateSection(t *testing.T) {
	e := setup(t)
	ref := e.templated(t, wAlice)
	e.saveTpl(t, "Description", "The server sends no HSTS header.")
	e.saveTpl(t, "Impact", "Traffic can be read.")
	n := e.commits(t)
	e.used(t, "alice", useForm(t, e.compared(t, "alice"), "Description"))
	if got := e.sectionOf(t, ref, "Description"); got != "The server sends no HSTS header." {
		t.Errorf("Description %q", got)
	}
	if got := e.sectionOf(t, ref, "Impact"); got != "" {
		t.Errorf("Impact %q", got)
	}
	if got := e.commits(t); got != n+1 || e.lastCommit(t) != "alice|F-002: edit Description" {
		t.Errorf("%d commits, the last %s", got-n, e.lastCommit(t))
	}
	b := e.compared(t, "alice")
	wantPart(t, "the section used", b, "Description", false, false)
	wantPart(t, "the other one", b, "Impact", false, true)
	now, err := e.srv.Store.Finding("acme", ref.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := now.F.Meta.Extra[store.TemplateCommitKey], ref.F.Meta.Extra[store.TemplateCommitKey]; got != want {
		t.Errorf("template_commit %v, was %v", got, want)
	}
	if got := tplSlot(t, e.do(t, "alice", "GET", "/e/acme/f/002", nil, nil).Body.String()); got != marked(chip("v1 → v3")) {
		t.Errorf("the chip: %s", got)
	}
}

// The text written is the one the page showed, also when the template got
// another one meanwhile.
func TestUseTakesTheShownVersion(t *testing.T) {
	e := setup(t)
	ref := e.templated(t, wAlice)
	e.saveTpl(t, "Description", "The second text.")
	form := useForm(t, e.compared(t, "alice"), "Description")
	e.saveTpl(t, "Description", "The third text.")
	e.used(t, "alice", form)
	if got := e.sectionOf(t, ref, "Description"); got != "The second text." {
		t.Fatalf("Description %q", got)
	}
	wantPart(t, "the third text", e.compared(t, "alice"), "Description", true, true)
}

func TestUseRefused(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	e.outsider(t)
	ref := e.templated(t, wAlice)
	e.saveTpl(t, "Impact", "Traffic can be read.")
	e.saveTpl(t, "Vendor note", "Ask them.")
	form := useForm(t, e.compared(t, "alice"), "Impact")
	shown := form.Get("commit")
	e.saveTpl(t, "Impact", "")
	blank := tplHead(t, e)
	e.pushTpl(t, func(s string) string { return s + "\n## Remediation\n\nTwice.\n" })
	twice := tplHead(t, e)
	e.addTemplate(t, "other", "Other")
	hs, err := e.srv.Store.TemplateHistories()
	if err != nil {
		t.Fatal(err)
	}
	n := e.commits(t)
	refused := func(when, user string, form url.Values, code int, msg string) {
		t.Helper()
		rec := e.do(t, user, "POST", cmpURL+"/use", form, nil)
		b := rec.Body.String()
		if rec.Code != code || !strings.Contains(b, msg) {
			t.Errorf("%s: %d\n%s", when, rec.Code, b)
		}
		if code == http.StatusConflict && !strings.Contains(b, `<div class="errslot"><p class="error" title="`+msg+`">`+msg+`</p></div>`) {
			t.Errorf("%s: the message is not in its slot", when)
		}
		if e.commits(t) != n {
			t.Fatalf("%s: a commit was made: %s", when, e.lastCommit(t))
		}
	}
	const changed = "Impact changed since; reload"
	refused("a stale base", "alice", but(form, "base", store.BodyHash("another text")), http.StatusConflict, changed)
	refused("no base", "alice", but(form, "base", ""), http.StatusConflict, changed)
	refused("a section left blank there", "alice", but(form, "commit", blank), http.StatusConflict, changed)
	refused("a section there twice", "alice", but(but(form, "commit", twice), "section", "Remediation"), http.StatusConflict, "Remediation changed since; reload")
	refused("a section nothing knows", "alice", but(form, "section", "Nope"), http.StatusConflict, "Nope changed since; reload")
	refused("a section the finding and the structure lack", "alice", but(but(form, "base", store.BodyHash("")), "section", "Vendor note"), http.StatusConflict, "Vendor note changed since; reload")
	refused("no commit", "alice", but(form, "commit", ""), http.StatusNotFound, "")
	refused("an unknown commit", "alice", but(form, "commit", strings.Repeat("a", 40)), http.StatusNotFound, "")
	refused("the recorded commit", "alice", but(form, "commit", ref.F.Meta.Extra[store.TemplateCommitKey].(string)), http.StatusNotFound, "")
	refused("another template's", "alice", but(form, "commit", hs["other"][0].Hash), http.StatusNotFound, "")
	const who = "only the author, a director or a lead can use a template"
	refused("a reviewer", "bob", form, http.StatusForbidden, who)
	refused("another pentester", "pen2", form, http.StatusForbidden, who)
	other := e.do(t, "eve", "POST", "/e/acme/f/002/history/restore", form, nil)
	refused("an account of another team", "eve", form, other.Code, other.Body.String())
	if other.Code != http.StatusNotFound {
		t.Errorf("an account of another team: %d", other.Code)
	}
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	n = e.commits(t)
	refused("archived", "dora", form, http.StatusForbidden, who)
	if err := e.srv.Store.Unarchive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	if form.Get("commit") != shown {
		t.Fatal("the form was changed")
	}
	e.used(t, "alice", form) // and the form is good
}

// tplHead is the newest commit of the template missing-hsts.
func tplHead(t *testing.T, e *env) string {
	t.Helper()
	hs, err := e.srv.Store.TemplateHistories()
	if err != nil {
		t.Fatal(err)
	}
	return hs["missing-hsts"][0].Hash
}

// A section renamed between the page and the click is refused: its old name
// is not written into the finding again. The finding has no such heading, so
// the page's base fits before and after.
func TestUseAfterRename(t *testing.T) {
	e := setup(t)
	ref := e.templated(t, wAlice)
	e.pushText(t, ref, fileWithout(t, "Impact"))
	e.saveTpl(t, "Impact", "Traffic can be read.")
	form := useForm(t, e.compared(t, "alice"), "Impact")
	v := e.structForm()
	v["section"] = replaced(v["section"], "Impact", "Business impact")
	v.Set("op", "save")
	if rec := e.do(t, "dora", "POST", "/admin/structure", v, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("rename: %d", rec.Code)
	}
	rec := e.do(t, "alice", "POST", cmpURL+"/use", form, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "Impact changed since; reload") {
		t.Errorf("%d\n%s", rec.Code, rec.Body.String())
	}
	b, err := os.ReadFile(filepath.Join(e.dir, "engagements", "acme", "findings", ref.Dir, "finding.md"))
	if err != nil || strings.Contains(string(b), "## Impact\n") {
		t.Errorf("finding.md: %v\n%s", err, b)
	}
	// the page drawn with the refusal has the new name, and its button works
	e.used(t, "alice", useForm(t, rec.Body.String(), "Business impact"))
	if got := e.sectionOf(t, ref, "Business impact"); got != "Traffic can be read." {
		t.Errorf("Business impact %q", got)
	}
}

// In verification Use is an edit like any other: the sign-offs were for the
// text of before.
func TestUseVoidsSignOff(t *testing.T) {
	e := setup(t)
	ref := e.templated(t, wAlice)
	e.saveTpl(t, "Impact", "Traffic can be read.")
	e.putState(t, "F-002", db.State{Status: "verification", Reviewers: []db.Reviewer{{Name: "bob", ClearedHash: ref.Full}}})
	cleared := func() []string {
		t.Helper()
		now, err := e.srv.Store.Finding("acme", ref.Dir)
		if err != nil || now.F.Meta.Status != "verification" {
			t.Fatalf("%+v %v", now.F.Meta, err)
		}
		return now.F.Meta.ClearedBy
	}
	if got := cleared(); !slices.Equal(got, []string{"bob"}) {
		t.Fatalf("signed off by %v before", got)
	}
	e.used(t, "dora", useForm(t, e.compared(t, "dora"), "Impact"))
	if got := cleared(); len(got) != 0 {
		t.Errorf("signed off by %v after", got)
	}
}

// On a complete finding a director's Use takes the approval along, as a
// director's edit does.
func TestUseKeepsApproval(t *testing.T) {
	e := setup(t)
	ref := e.templated(t, wAlice)
	e.saveTpl(t, "Impact", "Traffic can be read.")
	e.putState(t, "F-002", db.State{Status: "complete", ApprovedHash: ref.Full})
	form := useForm(t, e.compared(t, "dora"), "Impact")
	if rec := e.do(t, "alice", "POST", cmpURL+"/use", form, nil); rec.Code != http.StatusForbidden {
		t.Errorf("the author of a complete finding: %d", rec.Code)
	}
	e.used(t, "dora", form)
	now, err := e.srv.Store.Finding("acme", ref.Dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := e.srv.Store.DB().State("acme", "F-002")
	if err != nil {
		t.Fatal(err)
	}
	if now.F.Meta.Status != "complete" || now.Full == ref.Full || st.ApprovedHash != now.Full {
		t.Errorf("status %s, approved %s, content %s, before %s", now.F.Meta.Status, st.ApprovedHash, now.Full, ref.Full)
	}
}

// Restore on the History page undoes Use.
func TestUseThenRestore(t *testing.T) {
	e := setup(t)
	ref := e.templated(t, wAlice)
	e.write(t, ref, "Description", "My own text.")
	e.saveTpl(t, "Description", "The server sends no HSTS header.")
	before, err := e.srv.Store.EngHead("acme")
	if err != nil {
		t.Fatal(err)
	}
	e.used(t, "alice", useForm(t, e.compared(t, "alice"), "Description"))
	b := e.do(t, "alice", "GET", "/e/acme/f/002/history?ev="+before, nil, nil).Body.String()
	v := url.Values{}
	for _, m := range hiddenRe.FindAllStringSubmatch(partRow(t, b, "Description"), -1) {
		v.Set(m[1], m[2])
	}
	if rec := e.do(t, "alice", "POST", "/e/acme/f/002/history/restore", v, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("restore: %d", rec.Code)
	}
	if got := e.sectionOf(t, ref, "Description"); got != "My own text." {
		t.Errorf("Description %q", got)
	}
}

// Every account of the simple workflow may use it, on a colleague's complete
// finding too, which stays complete.
func TestUseSimple(t *testing.T) {
	e := setupSimple(t)
	ref := e.templated(t, wAnna)
	e.saveTpl(t, "Impact", "Traffic can be read.")
	e.putState(t, "F-002", db.State{Status: "complete", ApprovedHash: ref.Full})
	e.used(t, "ben", useForm(t, e.compared(t, "ben"), "Impact"))
	now, err := e.srv.Store.Finding("acme", ref.Dir)
	if err != nil || now.F.Meta.Status != "complete" || e.sectionOf(t, ref, "Impact") != "Traffic can be read." {
		t.Errorf("%+v %v", now.F.Meta, err)
	}
}
