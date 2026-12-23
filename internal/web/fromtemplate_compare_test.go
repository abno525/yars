package web

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

// cmpURL is Compare of the finding e.templated makes.
const cmpURL = "/e/acme/f/002/from-template"

// hstsText is the Description of the template missing-hsts as e.addTemplate
// makes it.
const hstsText = "The server does not send Missing HSTS."

// pushTpl commits another text of the template missing-hsts past the checks.
func (e *env) pushTpl(t *testing.T, edit func(string) string) {
	t.Helper()
	p := filepath.Join(filepath.FromSlash(store.TemplatesDir), "missing-hsts.md")
	b, err := os.ReadFile(filepath.Join(e.dir, p))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.dir, p), []byte(edit(string(b))), 0o600); err != nil {
		t.Fatal(err)
	}
	c := exec.Command("git", "-C", e.dir, "-c", "user.name=dora", "-c", "user.email=dora@acme.example", "-c", "commit.gpgsign=false", "commit", "-qm", "pushed", "--", p)
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("git: %v\n%s", err, out)
	}
	e.srv.Store.Invalidate("")
}

// pushText commits another text of ref's file past the checks.
func (e *env) pushText(t *testing.T, ref store.FindingRef, edit func(string) string) {
	t.Helper()
	pushSteps(t, e, ref.EngID, wAlice, func(findings string) error {
		p := filepath.Join(findings, ref.Dir, "finding.md")
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(p, []byte(edit(string(b))), 0o644)
	})
}

// fileWithout takes a section out of a finding or template file.
func fileWithout(t *testing.T, name string) func(string) string {
	return func(text string) string {
		f, err := finding.Parse([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		f.Sections = slices.DeleteFunc(f.Sections, func(s finding.Section) bool { return s.Name == name })
		return string(f.Bytes())
	}
}

// write saves a section of ref on the website.
func (e *env) write(t *testing.T, ref store.FindingRef, section, body string) {
	t.Helper()
	if err := e.srv.Store.UpdateSection(ref.EngID, ref.Dir, section, body, "", wDora); err != nil {
		t.Fatal(err)
	}
}

// putState stores the workflow state of the finding fid of acme.
func (e *env) putState(t *testing.T, fid string, st db.State) {
	t.Helper()
	if err := e.srv.Store.DB().TxFor("acme", func(tx *db.Tx) error { return tx.PutState("acme", fid, st) }); err != nil {
		t.Fatal(err)
	}
}

// compared is Compare as user sees it.
func (e *env) compared(t *testing.T, user string) string {
	t.Helper()
	rec := e.do(t, user, "GET", cmpURL, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("Compare as %s: %d", user, rec.Code)
	}
	return rec.Body.String()
}

// partRow is the row over the changed part name.
func partRow(t *testing.T, b, name string) string {
	t.Helper()
	row := between(b, `<h3 title="`+name+`">`, `<div class="lines flush">`)
	if row == "" {
		t.Fatalf("no part %q:\n%s", name, between(b, "<main>", "</main>"))
	}
	return row
}

const (
	useSlot   = `<span class="slot w96"></span>`
	noEdited  = `<span class="tagslot"></span>`
	editedTag = `<span class="tagslot"><span class="tag warn">Edited</span></span>`
)

// wantPart checks the slots of one part's row: the Edited tag and Use, or the
// room they leave.
func wantPart(t *testing.T, what, b, name string, edited, use bool) {
	t.Helper()
	row := partRow(t, b, name)
	btn := `<button class="btn secondary sm w96" data-confirm="Use ` + name + `?">Use</button>`
	if strings.Contains(row, editedTag) != edited || strings.Contains(row, noEdited) == edited {
		t.Errorf("%s: Edited is not %v:\n%s", what, edited, row)
	}
	if strings.Contains(row, btn) != use || strings.Contains(row, useSlot) == use || strings.Contains(row, "<form") != use {
		t.Errorf("%s: Use is not %v:\n%s", what, use, row)
	}
}

// Compare shows what the template changed since the version the finding took,
// as History shows a commit.
func TestComparePage(t *testing.T) {
	e := setup(t)
	e.templated(t, wAlice)
	e.saveTpl(t, "Description", "The server sends no HSTS header.")
	e.saveTpl(t, "Impact", "Traffic can be read.")
	b := e.compared(t, "alice")
	noInline(t, "Compare", b)
	d := between(b, `class="panel hdiff"`, "</section>")
	wantAll(t, "Compare", b,
		"<title>F-002 template · YARS</title>",
		`<h1 title="Template · Missing HSTS">Template · Missing HSTS</h1>`,
		`<div class="actions"><span class="slot w128"></span><a class="btn secondary w128" href="/templates/missing-hsts">Template</a><a class="btn secondary w128" href="/e/acme/f/002">Back</a></div>`,
		`<div class="errslot"></div>`)
	wantAll(t, "the panel", d,
		"<h2>v1 → v3</h2>", `<span class="minus">−1</span> <span class="plus">+2</span></span></div>`,
		`<a class="on" href="`+cmpURL+`">Diff</a><a class="" href="`+cmpURL+`?view=full">Full text</a>`,
		`action="`+cmpURL+`/use"`)
	if !hasLine(d, "del", hstsText) || !hasLine(d, "add", "The server sends no HSTS header.") || !hasLine(d, "add", "Traffic can be read.") {
		t.Errorf("lines:\n%s", d)
	}
	if n := strings.Count(d, `<div class="dhead flush">`); n != 2 {
		t.Errorf("%d parts", n)
	}
	wantPart(t, "Description", b, "Description", false, true)
	wantPart(t, "Impact", b, "Impact", false, true)
	if strings.Contains(d, "data-nav") || strings.Contains(d, "data-arrows") {
		t.Error("the page has keys of its own")
	}
	full := between(e.do(t, "alice", "GET", cmpURL+"?view=full", nil, nil).Body.String(), `class="panel hdiff"`, "</section>")
	if strings.Contains(full, `class="ln del"`) || !strings.Contains(full, "The server sends no HSTS header.") || !strings.Contains(full, `<a class="on" href="`+cmpURL+`?view=full">`) {
		t.Errorf("full text:\n%s", full)
	}
}

// Which part has Use, and which the Edited tag.
func TestCompareParts(t *testing.T) {
	const next = "The server sends no HSTS header."
	newText := func(t *testing.T, e *env, _ store.FindingRef) { e.saveTpl(t, "Description", next) }
	for name, c := range map[string]struct {
		part        string
		do          func(t *testing.T, e *env, ref store.FindingRef)
		edited, use bool
	}{
		"front matter": {part: "Front matter", do: func(t *testing.T, e *env, ref store.FindingRef) {
			e.pushTpl(t, func(s string) string { return strings.Replace(s, "title: Missing HSTS", "title: No HSTS", 1) })
		}},
		"not comparable": {part: "finding.md", do: func(t *testing.T, e *env, ref store.FindingRef) {
			e.pushTpl(t, func(s string) string { return s + "\n## Description\n\nTwice.\n" })
			e.write(t, ref, "Description", "My own text.")
		}},
		"gone in the template": {part: "Description", do: func(t *testing.T, e *env, ref store.FindingRef) {
			e.pushTpl(t, fileWithout(t, "Description"))
			e.write(t, ref, "Description", "My own text.")
		}},
		"blank in the template": {part: "Description", do: func(t *testing.T, e *env, ref store.FindingRef) {
			e.saveTpl(t, "Description", "")
			e.write(t, ref, "Description", "My own text.")
		}},
		"twice in the finding": {part: "Description", do: func(t *testing.T, e *env, ref store.FindingRef) {
			newText(t, e, ref)
			e.pushText(t, ref, func(s string) string { return s + "\n## Description\n\nTwice.\n" })
		}},
		"behind an open fence in the finding": {part: "Remediation", do: func(t *testing.T, e *env, ref store.FindingRef) {
			e.saveTpl(t, "Remediation", "Send it.")
			e.pushText(t, ref, func(s string) string { return strings.Replace(s, "## Impact\n", "## Impact\n\n```\nopen\n", 1) })
		}},
		"no text the store takes": {part: "References", do: func(t *testing.T, e *env, ref store.FindingRef) {
			e.pushTpl(t, func(s string) string { return s + "\n```\nopen\n" })
		}},
		"no name the store takes": {part: "# Notes", do: func(t *testing.T, e *env, ref store.FindingRef) {
			e.pushTpl(t, func(s string) string { return s + "\n## # Notes\n\nTheirs.\n" })
			e.pushText(t, ref, func(s string) string { return s + "\n## # Notes\n\nMine.\n" })
		}},
		"unknown to the finding and the structure": {part: "Vendor note", do: func(t *testing.T, e *env, ref store.FindingRef) {
			e.saveTpl(t, "Vendor note", "Ask them.")
		}},
		"the new text already": {part: "Description", do: func(t *testing.T, e *env, ref store.FindingRef) {
			newText(t, e, ref)
			e.write(t, ref, "Description", next)
		}},
		"the new text with other line ends": {part: "Description", do: func(t *testing.T, e *env, ref store.FindingRef) {
			e.saveTpl(t, "Description", next+"\n\nSecond line.")
			e.pushText(t, ref, func(s string) string {
				return strings.ReplaceAll(strings.Replace(s, hstsText, next+"\n\nSecond line.\n", 1), "\n", "\r\n")
			})
		}},
		"the old text": {part: "Description", do: newText, use: true},
		"another text": {part: "Description", do: func(t *testing.T, e *env, ref store.FindingRef) {
			newText(t, e, ref)
			e.write(t, ref, "Description", "My own text.")
		}, edited: true, use: true},
		"emptied by the author": {part: "Description", do: func(t *testing.T, e *env, ref store.FindingRef) {
			newText(t, e, ref)
			e.write(t, ref, "Description", "")
		}, edited: true, use: true},
		"a section the finding lacks": {part: "Impact", do: func(t *testing.T, e *env, ref store.FindingRef) {
			e.saveTpl(t, "Impact", "Traffic can be read.")
			e.pushText(t, ref, fileWithout(t, "Impact"))
		}, use: true},
		"a section of the finding's own": {part: "Vendor note", do: func(t *testing.T, e *env, ref store.FindingRef) {
			e.saveTpl(t, "Vendor note", "Ask them.")
			e.write(t, ref, "Vendor note", "Asked.")
		}, edited: true, use: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			c.do(t, e, e.templated(t, wAlice))
			wantPart(t, name, e.compared(t, "alice"), c.part, c.edited, c.use)
		})
	}
}

// Use is Restore's: the author and directors, while the finding may be
// edited. Everybody else sees the same page with the room it leaves.
func TestCompareWhoMayUse(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	ref := e.templated(t, wAlice)
	e.saveTpl(t, "Description", "The server sends no HSTS header.")
	e.write(t, ref, "Description", "My own text.")
	want := func(when string, may ...string) {
		t.Helper()
		for _, u := range []string{"alice", "bob", "pen2", "dora"} {
			wantPart(t, when+" as "+u, e.compared(t, u), "Description", true, slices.Contains(may, u))
		}
	}
	want("a draft", "alice", "dora")
	now, err := e.srv.Store.Finding("acme", ref.Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range []string{"complete", "reported"} {
		e.putState(t, "F-002", db.State{Status: st, ApprovedHash: now.Full})
		want(st, "dora")
	}
	e.putState(t, "F-002", db.State{Status: "draft"})
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	want("archived")
}

func TestCompareNotFound(t *testing.T) {
	e := setup(t)
	ref := e.templated(t, wAlice)
	gone := func(when, url string) {
		t.Helper()
		if rec := e.do(t, "alice", "GET", url, nil, nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d", when, rec.Code)
		}
	}
	gone("no template", fshort+"/from-template")
	gone("the newest version", cmpURL)
	gone("no such finding", "/e/acme/f/099/from-template")
	e.saveTpl(t, "Impact", "Traffic can be read.")
	e.compared(t, "alice")
	e.outsider(t)
	rec, other := e.do(t, "eve", "GET", cmpURL, nil, nil), e.do(t, "eve", "GET", "/e/acme/f/002/history", nil, nil)
	if rec.Code != http.StatusNotFound || rec.Code != other.Code || rec.Body.String() != other.Body.String() {
		t.Errorf("an account of another team: %d\n%s", rec.Code, rec.Body.String())
	}
	commit := ref.F.Meta.Extra[store.TemplateCommitKey]
	e.putMeta(t, ref, store.TemplateCommitKey, nil)
	gone("no version recorded", cmpURL)
	e.putMeta(t, ref, store.TemplateCommitKey, commit)
	e.compared(t, "alice")
	if err := e.srv.Store.DeleteTemplate("missing-hsts", e.authorOf(wDora)); err != nil {
		t.Fatal(err)
	}
	gone("the template deleted", cmpURL)
}

// Every account of the simple workflow has Use, on a complete finding too.
func TestCompareSimple(t *testing.T) {
	e := setupSimple(t)
	ref := e.templated(t, wAnna)
	e.saveTpl(t, "Description", "The server sends no HSTS header.")
	for _, st := range []db.State{{Status: "draft"}, {Status: "complete", ApprovedHash: ref.Full}} {
		e.putState(t, "F-002", st)
		for _, u := range []string{"anna", "ben"} {
			wantPart(t, st.Status+" as "+u, e.compared(t, u), "Description", false, true)
		}
	}
}

// A change that was taken back, and a rename of the structure alone, leave
// nothing to show.
func TestCompareTakenBack(t *testing.T) {
	e := setup(t)
	e.templated(t, wAlice)
	e.saveTpl(t, "Description", "Another text.")
	e.saveTpl(t, "Description", hstsText)
	if _, err := e.srv.Store.RenameNames("section", map[string]string{"Description": "Summary"}, e.authorOf(wDora)); err != nil {
		t.Fatal(err)
	}
	d := between(e.compared(t, "alice"), `class="panel hdiff"`, "</section>")
	if !strings.Contains(d, "<h2>v1 → v4</h2>") || !strings.Contains(d, `<p class="muted">—</p>`) || strings.Contains(d, "dhead") {
		t.Errorf("the panel:\n%s", d)
	}
}
