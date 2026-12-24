package web

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

// noTplSlot is what tplSlot finds in the head of a finding without a template.
const noTplSlot = ""

// templated is a finding of user made from the template missing-hsts, which it
// makes too.
func (e *env) templated(t *testing.T, u config.User) store.FindingRef {
	t.Helper()
	e.addTemplate(t, "missing-hsts", "Missing HSTS")
	made, err := e.srv.Store.CreateFindingFrom("acme", "HSTS on api", "missing-hsts", e.authorOf(u))
	if err != nil {
		t.Fatal(err)
	}
	ref, err := e.srv.Store.Finding("acme", made.Dir) // with its digest
	if err != nil || ref.Full == "" {
		t.Fatalf("%+v %v", ref, err)
	}
	return ref
}

// saveTpl changes a section of the template missing-hsts.
func (e *env) saveTpl(t *testing.T, section, body string) {
	t.Helper()
	if err := e.srv.Store.UpdateTemplateSection("missing-hsts", section, body, "", e.authorOf(wDora)); err != nil {
		t.Fatal(err)
	}
}

// putMeta commits a front-matter key of ref past the checks (nil: without it).
func (e *env) putMeta(t *testing.T, ref store.FindingRef, key string, val any) {
	t.Helper()
	pushSteps(t, e, ref.EngID, wAlice, func(findings string) error {
		p := filepath.Join(findings, ref.Dir, "finding.md")
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		f, err := finding.Parse(b)
		if err != nil {
			return err
		}
		if err := f.SetMeta(key, val); err != nil {
			return err
		}
		return os.WriteFile(p, f.Bytes(), 0o644)
	})
}

// tplSlot is the template slot in the crumbs line of b's one head: right after
// the ID, with no empty room between, and before the Jira issue's and the
// retest's.
func tplSlot(t *testing.T, b string) string {
	t.Helper()
	_, head, _ := strings.Cut(b, `id="fhead"`)
	crumbs := between(head, `<nav class="crumbs">`, "</nav>")
	_, rest, _ := strings.Cut(crumbs, `<span class="idchip">`)
	_, rest, _ = strings.Cut(rest, "</span>")
	slot, _, ok := strings.Cut(rest, `<span class="trackslot"></span><span class="rtslot">`)
	if !ok || slot != noTplSlot && !strings.HasPrefix(slot, `<span class="tplslot">`) || strings.Count(b, `class="tplslot"`) > 1 {
		t.Fatalf("the line is not ID, template, issue, retest:\n%s", crumbs)
	}
	return slot
}

// chip is the slot of the finding e.templated makes, with the version text: it
// opens the template, and Compare once there is a newer version.
func chip(ver string) string {
	url := "/templates/missing-hsts"
	if strings.Contains(ver, "→") {
		url = "/e/acme/f/002/from-template"
	}
	if ver != "" {
		ver = `<span class="ver">` + ver + `</span>`
	}
	return `<span class="tplslot"><a class="idchip" href="` + url + `" title="Missing HSTS"><span class="clip">missing-hsts</span>` + ver + `</a></span>`
}

// The head names the template a finding came from, the version it took and the
// newest one; without a template there is no slot.
func TestHeadShowsTemplateVersion(t *testing.T) {
	e := setup(t)
	ref := e.templated(t, wAlice)
	page := func(url string) string { return e.do(t, "alice", "GET", url, nil, nil).Body.String() }
	want := func(when, want string) {
		t.Helper()
		if got := tplSlot(t, page("/e/acme/f/002")); got != want {
			t.Errorf("%s:\n%s, want\n%s", when, got, want)
		}
	}
	want("the newest version", chip("v1"))
	noInline(t, "the page", page("/e/acme/f/002"))
	e.saveTpl(t, "Impact", "Traffic can be read.")
	want("a newer one", marked(chip("v1 → v2")))

	commit := ref.F.Meta.Extra[store.TemplateCommitKey].(string)
	e.putMeta(t, ref, store.TemplateCommitKey, nil)
	want("no version recorded", chip(""))
	e.putMeta(t, ref, store.TemplateCommitKey, strings.Repeat("a", 40))
	want("a commit the server does not have", chip("aaaaaaaa"))
	e.putMeta(t, ref, store.TemplateCommitKey, "<b>HEAD</b>")
	want("no commit id", chip(""))
	e.putMeta(t, ref, store.TemplateCommitKey, commit)
	if err := e.srv.Store.DeleteTemplate("missing-hsts", e.authorOf(wDora)); err != nil {
		t.Fatal(err)
	}
	want("the template deleted", `<span class="tplslot"><span class="idchip" title="missing-hsts"><span class="clip">missing-hsts</span><span class="ver">`+commit[:8]+`</span></span></span>`)

	if got := tplSlot(t, page(fshort)); got != noTplSlot {
		t.Errorf("without a template: %s", got)
	}
}

func TestHeadSlotInTitleEditor(t *testing.T) {
	e := setup(t)
	e.templated(t, wAlice)
	for url, want := range map[string]string{"/e/acme/f/002": chip("v1"), fshort: noTplSlot} {
		if got := tplSlot(t, e.do(t, "alice", "GET", url+"/title/edit", nil, hxReq).Body.String()); got != want {
			t.Errorf("%s: %s, want %s", url, got, want)
		}
	}
}

// A save of the template changes no finding, and the head follows it all the
// same; the section panels, which show nothing of it, stay.
func TestHeadFollowsTemplateSave(t *testing.T) {
	e := setup(t)
	e.templated(t, wAlice)
	b := e.do(t, "alice", "GET", "/e/acme/f/002", nil, nil).Body.String()
	live := func(id string) string {
		return strings.ReplaceAll(regexp.MustCompile(`hx-get="([^"]+)"`).FindStringSubmatch(openTag(t, b, id))[1], "&amp;", "&")
	}
	head, section := live("fhead"), live("s-impact")
	if rec := e.do(t, "alice", "GET", head, nil, hxReq); rec.Code != 204 {
		t.Fatalf("nothing changed: %d", rec.Code)
	}
	e.saveTpl(t, "Impact", "Traffic can be read.")
	rec := e.do(t, "alice", "GET", head, nil, hxReq)
	if rec.Code != 200 || tplSlot(t, rec.Body.String()) != marked(chip("v1 → v2")) {
		t.Fatalf("after a save of the template: %d\n%s", rec.Code, rec.Body.String())
	}
	b = rec.Body.String()
	if rec := e.do(t, "alice", "GET", live("fhead"), nil, hxReq); rec.Code != 204 {
		t.Errorf("the new head's own address: %d", rec.Code)
	}
	if rec := e.do(t, "alice", "GET", section, nil, hxReq); rec.Code != 204 {
		t.Errorf("a section panel: %d", rec.Code)
	}
	// a finding without a template asks nothing about one
	b = e.do(t, "alice", "GET", fshort, nil, nil).Body.String()
	if u := live("fhead"); strings.Contains(u, "&t=") {
		t.Errorf("a head without a template: %s", u)
	}
}

// The slot's width is fixed: the name is cut in it, the version is not, and
// the line keeps its height.
func TestTemplateChipStyle(t *testing.T) {
	css := styleSheet(t)
	css.want(t, ".crumbs .tplslot", "width: 168px", "height: 22px", "flex: none", "display: inline-flex", "min-width: 0")
	css.want(t, ".tplslot .idchip", "max-width: 100%", "min-width: 0", "flex: 0 1 auto", "gap: 6px")
	css.want(t, ".tplslot .ver", "flex: none")
	css.want(t, ".idchip", "height: 22px")
}

func TestTemplatedFindingStartsNoGit(t *testing.T) {
	e := setupSerial(t) // counts git processes
	e.templated(t, wAlice)
	e.saveTpl(t, "Impact", "Traffic can be read.")
	for _, p := range []string{"/e/acme/f/002", "/e/acme/f/002/head"} {
		e.do(t, "alice", "GET", p, nil, nil)
		n := gitrepo.Spawned()
		if rec := e.do(t, "alice", "GET", p, nil, nil); rec.Code != 200 {
			t.Fatalf("%s: %d", p, rec.Code)
		}
		if got := gitrepo.Spawned() - n; got != 0 {
			t.Errorf("%s: %d git processes", p, got)
		}
	}
}

func TestHeadTemplateTitleEscaped(t *testing.T) {
	e := setup(t)
	e.addTemplate(t, "odd", `<b>x</b>"`)
	if _, err := e.srv.Store.CreateFindingFrom("acme", "Odd", "odd", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	if got := tplSlot(t, e.do(t, "alice", "GET", "/e/acme/f/002", nil, nil).Body.String()); strings.Contains(got, "<b>") || !strings.Contains(got, `title="&lt;b&gt;x&lt;/b&gt;&#34;"`) {
		t.Fatalf("slot: %s", got)
	}
}

// A template whose title is empty once it is cleaned is there all the same:
// the chip links it, under its name.
func TestHeadTemplateWithoutTitle(t *testing.T) {
	e := setup(t)
	e.addTemplate(t, "odd", "\u200e")
	if _, err := e.srv.Store.CreateFindingFrom("acme", "Odd", "odd", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	want := `<span class="tplslot"><a class="idchip" href="/templates/odd" title="odd"><span class="clip">odd</span><span class="ver">v1</span></a></span>`
	if got := tplSlot(t, e.do(t, "alice", "GET", "/e/acme/f/002", nil, nil).Body.String()); got != want {
		t.Errorf("%s, want\n%s", got, want)
	}
}

// The simple workflow's head shows the same, for every account.
func TestHeadTemplateSimple(t *testing.T) {
	e := setupSimple(t)
	e.templated(t, wAnna)
	e.saveTpl(t, "Impact", "Traffic can be read.")
	for _, u := range []string{"anna", "ben"} {
		for url, want := range map[string]string{"/e/acme/f/002": marked(chip("v1 → v2")), fshort: noTplSlot} {
			if got := tplSlot(t, e.do(t, u, "GET", url, nil, nil).Body.String()); got != want {
				t.Errorf("%s as %s: %s, want %s", url, u, got, want)
			}
		}
	}
}

// A template that cannot be read is not in the head: the page opens, and the
// error is in the log.
func TestHeadTemplateErrorLeavesNoSlot(t *testing.T) {
	e := setup(t)
	e.templated(t, wAlice)
	p := filepath.Join(e.dir, filepath.FromSlash(store.TemplatesDir), "missing-hsts.md")
	if err := os.WriteFile(p, []byte("no front matter\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := e.do(t, "alice", "GET", "/e/acme/f/002", nil, nil)
	if rec.Code != 200 || tplSlot(t, rec.Body.String()) != noTplSlot {
		t.Fatalf("%d: %s", rec.Code, tplSlot(t, rec.Body.String()))
	}
	if l := e.log.Text(); !strings.Contains(l, "the finding's template is not read") || strings.Contains(l, "HSTS on api") {
		t.Fatalf("log: %s", l)
	}
}
