package web

import (
	"html"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

// saveAll is More › Save all's address on the test finding.
const saveAll = fshort + "/save-all"

var (
	inputRe    = regexp.MustCompile(`<input [^>]*>`)
	attrRe     = regexp.MustCompile(` ([^\s="<>]+)(?:="([^"]*)")?`)
	textareaRe = regexp.MustCompile(`(?s)<textarea name="([^"]+)"[^>]*>(.*?)</textarea>`)
	selectRe   = regexp.MustCompile(`(?s)(<select [^>]*>)(.*?)</select>`)
	optionRe   = regexp.MustCompile(`<option [^>]*>`)
)

// tagAttrs are the attributes of an opening tag.
func tagAttrs(tag string) map[string]string {
	a := map[string]string{}
	for _, m := range attrRe.FindAllStringSubmatch(tag, -1) {
		a[m[1]] = html.UnescapeString(m[2])
	}
	return a
}

// editorForm is what the browser sends of the editor b (FormData): its
// named fields (hidden, text, the checked radios), text boxes and selects
// (the selected option, else the first; none of a disabled one).
func editorForm(b string) url.Values {
	out := url.Values{}
	for _, m := range selectRe.FindAllStringSubmatch(b, -1) {
		sel, val, picked := tagAttrs(m[1]), "", false
		for i, tag := range optionRe.FindAllString(m[2], -1) {
			o := tagAttrs(tag)
			if _, on := o["selected"]; on && !picked || i == 0 {
				val, picked = o["value"], on
			}
		}
		if _, off := sel["disabled"]; !off && sel["name"] != "" {
			out.Add(sel["name"], val)
		}
	}
	for _, tag := range inputRe.FindAllString(b, -1) {
		a := tagAttrs(tag)
		_, checked := a["checked"]
		switch typ := a["type"]; {
		case a["name"] == "", typ == "file", typ == "radio" && !checked:
		default:
			out.Add(a["name"], a["value"])
		}
	}
	for _, m := range textareaRe.FindAllStringSubmatch(b, -1) {
		out.Add(m[1], html.UnescapeString(strings.TrimPrefix(m[2], "\n")))
	}
	return out
}

// opened is the form of the editor at path (after the finding's address)
// as user opened it.
func (e *env) opened(t *testing.T, user, path string) url.Values {
	t.Helper()
	rec := e.do(t, user, "GET", fshort+path, nil, hxReq)
	if rec.Code != 200 {
		t.Fatalf("%s: %d %s", path, rec.Code, rec.Body.String())
	}
	return editorForm(rec.Body.String())
}

// sent is one open editor in Save all's request: its part's key and form.
type sent struct {
	key  string
	form url.Values
}

// allForm is Save all's request: each editor's fields under its part's key
// (<key>/<field>), the keys in part, in the editors' order.
func allForm(eds ...sent) url.Values {
	out := url.Values{}
	for _, ed := range eds {
		out.Add("part", ed.key)
		for k, vs := range ed.form {
			for _, v := range vs {
				out.Add(ed.key+"/"+k, v)
			}
		}
	}
	return out
}

// editAll is every editor of the finding as user opened them (Edit all):
// the title, Details, assets, CVSS, Classification and each section the page
// shows.
func (e *env) editAll(t *testing.T, user string) []sent {
	t.Helper()
	eds := []sent{{"title", e.opened(t, user, "/title/edit")}, {"details", e.opened(t, user, "/details/edit")},
		{"assets", e.opened(t, user, "/assets/edit")}, {"cvss", e.opened(t, user, "/cvss/edit")}, {"refs", e.opened(t, user, "/refs/edit")}}
	ref, err := e.srv.Store.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range e.srv.sectionNames(ref) {
		key := "s/" + url.PathEscape(name)
		eds = append(eds, sent{key, e.opened(t, user, "/"+key+"/edit")})
	}
	return eds
}

// oobTags are the opening tags of the elements b sends out of band.
func oobTags(b string) []string {
	return regexp.MustCompile(`<[a-z]+ [^>]*hx-swap-oob="true"[^>]*>`).FindAllString(b, -1)
}

// Save all writes every changed editor of the finding in one commit, which
// names the finding and the parts. Each sent editor closes: its read panel
// and the head come back out of band (the request swaps nothing itself),
// and the head brings More's entries along.
func TestSaveAllOneCommit(t *testing.T) {
	e := setup(t)
	title := e.opened(t, "alice", "/title/edit")
	details := e.opened(t, "alice", "/details/edit")
	cv := e.opened(t, "alice", "/cvss/edit")
	impact := e.opened(t, "alice", "/s/Impact/edit")
	title.Set("title", "Blind SQL injection")
	details.Set("row:Location", "POST /login")
	cv.Set("C", "H")
	cv.Set("I", "N")
	cv.Set("A", "N")
	cv.Set("reason_C", "Reads every table")
	impact.Set("body", "Reads every table.")
	before := e.commits(t)
	rec := e.do(t, "alice", "POST", saveAll, allForm(sent{"title", title}, sent{"details", details}, sent{"cvss", cv}, sent{"s/Impact", impact}), hxReq)
	b := rec.Body.String()
	if rec.Code != 200 {
		t.Fatalf("save all %d:\n%s", rec.Code, b)
	}
	if n := e.commits(t); n != before+1 || e.lastCommit(t) != "alice|F-001: edit title, edit details, set CVSS 7.5, edit Impact" {
		t.Fatalf("%d commits, last %q", n-before, e.lastCommit(t))
	}
	ref, _ := e.srv.Store.Finding("acme", fdir)
	body, _ := ref.F.Section("Impact")
	if m := ref.F.Meta; m.Title != "Blind SQL injection" || m.Details["Location"] != "POST /login" || !strings.Contains(m.CVSS, "/C:H/") ||
		m.CVSSReasons["C"] != "Reads every table" || strings.TrimSpace(body) != "Reads every table." || ref.Dir != fdir {
		t.Fatalf("stored %+v, Impact %q", m, body)
	}
	for _, id := range []string{"fhead", "details", "cvss", "s-impact"} {
		if tag := tagOf(b, id); !strings.Contains(tag, ` hx-swap-oob="true"`) || strings.Contains(tag, "editing") || !strings.Contains(tag, "data-sse") {
			t.Errorf("#%s: %q", id, tag)
		}
	}
	if strings.Contains(b, "<form class=") || strings.Contains(b, `class="panel editing`) {
		t.Errorf("an editor came back:\n%s", b)
	}
	// the head carries the severity: the CVSS panel sends none of its own
	if n := strings.Count(b, `id="sevpill"`); n != 1 || !strings.Contains(between(b, `id="sevpill"`, "</span></span>"), "high") {
		t.Errorf("%d severity pills:\n%s", n, b)
	}
	for _, id := range []string{"rename", "edit-all", "save-all"} {
		if tag := tagOf(b, id); !strings.Contains(tag, ` hx-swap-oob="true"`) {
			t.Errorf("#%s: %q", id, tag)
		}
	}
}

// One refused part writes nothing: a section changed meanwhile comes back
// as its editor with its conflict bar and the typed text, out of band; the
// other editors are not in the answer, so they stay open with their values.
// A section in conflict is left out of the next Save all (app.js): it waits
// for Keep mine or Take theirs, so the second Save all writes the others,
// and Keep mine writes the section over the text now.
func TestSaveAllConflictWritesNothing(t *testing.T) {
	e := setup(t)
	title := e.opened(t, "alice", "/title/edit")
	details := e.opened(t, "alice", "/details/edit")
	impact := e.opened(t, "alice", "/s/Impact/edit")
	// bob changes Impact over MCP while alice's editors are open
	if err := e.srv.Store.UpdateSection("acme", fdir, "Impact", "Bob wrote this.", "", e.authorOf(wBob)); err != nil {
		t.Fatal(err)
	}
	title.Set("title", "Mine")
	details.Set("row:Cause", "No escaping")
	impact.Set("body", "Alice wrote this.")
	before := e.commits(t)
	form := allForm(sent{"title", title}, sent{"details", details}, sent{"s/Impact", impact})
	rec := e.do(t, "alice", "POST", saveAll, form, hxReq)
	b := rec.Body.String()
	if rec.Code != http.StatusConflict {
		t.Fatalf("conflict %d:\n%s", rec.Code, b)
	}
	ref, _ := e.srv.Store.Finding("acme", fdir)
	if e.commits(t) != before || ref.F.Meta.Title != "SQL injection" || ref.F.Meta.Details["Cause"] != "" {
		t.Fatalf("a refused Save all wrote: %d commits, %+v", e.commits(t)-before, ref.F.Meta)
	}
	if tags := oobTags(b); len(tags) != 1 || !strings.Contains(tags[0], `class="panel editing conflict" id="s-impact"`) {
		t.Fatalf("out of band: %q\n%s", tags, b)
	}
	for _, want := range []string{">Alice wrote this.</textarea>", "Bob wrote this.", `<span class="pstate" data-pstate>Conflict</span>`} {
		if !strings.Contains(b, want) {
			t.Errorf("the conflict lacks %s:\n%s", want, b)
		}
	}
	// the second Save all: the others, as they were
	if rec := e.do(t, "alice", "POST", saveAll, allForm(sent{"title", title}, sent{"details", details}), hxReq); rec.Code != 200 {
		t.Fatalf("the second Save all %d:\n%s", rec.Code, rec.Body.String())
	}
	ref, _ = e.srv.Store.Finding("acme", fdir)
	if body, _ := ref.F.Section("Impact"); e.commits(t) != before+1 || e.lastCommit(t) != "alice|F-001: edit title, edit details" || strings.TrimSpace(body) != "Bob wrote this." {
		t.Fatalf("after the second: %q, Impact %q", e.lastCommit(t), body)
	}
	// Keep mine: the redrawn editor's own Save
	if rec := e.do(t, "alice", "POST", fshort+"/s/Impact", editorForm(b), hxReq); rec.Code != 200 || e.lastCommit(t) != "alice|F-001: edit Impact" {
		t.Fatalf("Keep mine %d, last %q", rec.Code, e.lastCommit(t))
	}
}

// An invalid part answers 400 and writes nothing: each refused editor comes
// back with the store's words and what was typed; no conflict, no head.
func TestSaveAllInvalidIs400(t *testing.T) {
	e := setup(t)
	title := e.opened(t, "alice", "/title/edit")
	assets := e.opened(t, "alice", "/assets/edit")
	details := e.opened(t, "alice", "/details/edit")
	title.Set("title", "two\nlines")
	assets.Set("host_0", "app.example")
	assets.Set("port_0", "99999")
	details.Set("row:Location", "POST /login")
	before := e.commits(t)
	rec := e.do(t, "alice", "POST", saveAll, allForm(sent{"title", title}, sent{"assets", assets}, sent{"details", details}), hxReq)
	b := rec.Body.String()
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid %d:\n%s", rec.Code, b)
	}
	if e.commits(t) != before {
		t.Fatal("an invalid Save all wrote")
	}
	tags := oobTags(b)
	if len(tags) != 2 || !strings.Contains(tags[0], `class="titlecol editing" id="fhead"`) || !strings.Contains(tags[1], `class="panel editing" id="assets"`) {
		t.Fatalf("out of band: %q\n%s", tags, b)
	}
	for _, want := range []string{">the title must be one line of 1–200 characters</span>", ">asset 1: port must be 1–65535</span>", `name="port_0" value="99999"`, `name="title" value="two`} {
		if !strings.Contains(b, want) {
			t.Errorf("the answer lacks %s:\n%s", want, b)
		}
	}
	// a vector with a metric unpicked is refused too, before the store
	cv := e.opened(t, "alice", "/cvss/edit")
	cv.Del("AV")
	title.Set("title", "Mine")
	rec = e.do(t, "alice", "POST", saveAll, allForm(sent{"title", title}, sent{"cvss", cv}), hxReq)
	if b := rec.Body.String(); rec.Code != http.StatusBadRequest || !strings.Contains(b, "All 8 base metrics required") || len(oobTags(b)) != 1 || e.commits(t) != before {
		t.Fatalf("an incomplete vector: %d\n%s", rec.Code, b)
	}
}

// Editors that hold the stored values write nothing and still close: a
// calculator left as it opened (the team's standards, no vector stored)
// writes no vector either.
func TestSaveAllUnchangedWritesNothing(t *testing.T) {
	bothStandards(t, saveAllUnchanged)
}

// bothStandards runs f where the calculator of a finding without a vector
// opens incomplete (C, I and A have no usual value), and where it opens with
// a whole vector, as in every data folder made by yars init of 1.0.
func bothStandards(t *testing.T, f func(*testing.T, *env)) {
	t.Run("incomplete", func(t *testing.T) { f(t, setup(t)) })
	t.Run("complete", func(t *testing.T) {
		e := setup(t)
		usualCIA(e)
		f(t, e)
	})
}

func saveAllUnchanged(t *testing.T, e *env) {
	eds := []sent{{"title", e.opened(t, "alice", "/title/edit")}, {"details", e.opened(t, "alice", "/details/edit")},
		{"assets", e.opened(t, "alice", "/assets/edit")}, {"cvss", e.opened(t, "alice", "/cvss/edit")}, {"refs", e.opened(t, "alice", "/refs/edit")}, {"s/Impact", e.opened(t, "alice", "/s/Impact/edit")}}
	before := e.commits(t)
	rec := e.do(t, "alice", "POST", saveAll, allForm(eds...), hxReq)
	b := rec.Body.String()
	if rec.Code != 200 || e.commits(t) != before {
		t.Fatalf("unchanged: %d, %d commits\n%s", rec.Code, e.commits(t)-before, b)
	}
	if ref, _ := e.srv.Store.Finding("acme", fdir); ref.F.Meta.CVSS != "" {
		t.Fatalf("an untouched calculator wrote %q", ref.F.Meta.CVSS)
	}
	for _, id := range []string{"fhead", "details", "assets", "cvss", "refs", "s-impact"} {
		if tag := tagOf(b, id); !strings.Contains(tag, ` hx-swap-oob="true"`) || strings.Contains(tag, "editing") {
			t.Errorf("#%s: %q", id, tag)
		}
	}
}

// An editor Edit all opened and the user left as it opened writes nothing,
// also where its value changed since (another user, MCP, a config change):
// Save all neither refuses it nor writes the old value back over the new
// one. A refused Save all leaves it out of the answer; the next one writes
// only what the user changed, and every editor closes on the value now.
func TestSaveAllUntouchedKeepsOthersChanges(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	if err := st.UpdateSection("acme", fdir, "Description", "Line one.\nLine two.", "", wAlice); err != nil {
		t.Fatal(err)
	}
	eds := e.editAll(t, "alice")
	at := map[string]url.Values{}
	for _, ed := range eds {
		at[ed.key] = ed.form
		// a textarea sends its lines with CRLF
		if b := ed.form.Get("body"); b != "" {
			ed.form.Set("body", strings.ReplaceAll(b, "\n", "\r\n"))
		}
	}
	// bob renames the finding, adds an asset and rewrites Description, and
	// the team drops a Details row, while alice's editors are open
	if err := st.UpdateTitle("acme", fdir, "Blind SQL injection", wBob); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateAssets("acme", fdir, []finding.Asset{{Host: "db.example"}}, "", wBob); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateSection("acme", fdir, "Description", "Written by Bob.", "", wBob); err != nil {
		t.Fatal(err)
	}
	c := e.srv.conf()
	c.DetailsRows = slices.DeleteFunc(slices.Clone(c.DetailsRows), func(n string) bool { return n == "Result" })
	st.SetConfig(c)
	// alice changes Impact, and leaves a metric of the calculator unpicked
	at["s/Impact"].Set("body", "Reads every table.")
	cv := at["cvss"]
	av := cv.Get("AV")
	cv.Del("AV")
	before := e.commits(t)
	rec := e.do(t, "alice", "POST", saveAll, allForm(eds...), hxReq)
	if b := rec.Body.String(); rec.Code != http.StatusBadRequest || e.commits(t) != before {
		t.Fatalf("refused: %d, %d commits\n%s", rec.Code, e.commits(t)-before, b)
	} else if tags := oobTags(b); len(tags) != 1 || !strings.Contains(tags[0], `id="cvss"`) {
		t.Fatalf("out of band: %q\n%s", tags, b)
	}
	cv.Set("AV", av)
	rec = e.do(t, "alice", "POST", saveAll, allForm(eds...), hxReq)
	b := rec.Body.String()
	if rec.Code != 200 || e.commits(t) != before+1 || e.lastCommit(t) != "alice|F-001: edit Impact" {
		t.Fatalf("save all: %d, %d commits, last %q\n%s", rec.Code, e.commits(t)-before, e.lastCommit(t), b)
	}
	ref, _ := st.Finding("acme", fdir)
	desc, _ := ref.F.Section("Description")
	impact, _ := ref.F.Section("Impact")
	if m := ref.F.Meta; m.Title != "Blind SQL injection" || len(m.Assets) != 1 || m.Assets[0].Host != "db.example" ||
		strings.TrimSpace(desc) != "Written by Bob." || strings.TrimSpace(impact) != "Reads every table." {
		t.Fatalf("stored %+v, Description %q, Impact %q", m, desc, impact)
	}
	for _, id := range []string{"fhead", "details", "assets", "cvss", "refs", "s-description", "s-impact"} {
		if tag := tagOf(b, id); !strings.Contains(tag, ` hx-swap-oob="true"`) || strings.Contains(tag, "editing") {
			t.Errorf("#%s: %q", id, tag)
		}
	}
	wantAll(t, "the answer", b, ">Blind SQL injection</h1>", "db.example", "Written by Bob.")
}

// A calculator opened on a finding without a vector shows the team's
// standards. Left as it opened, Save all writes nothing for it, also once
// the standards changed or someone set a vector meanwhile: it is neither
// refused nor written over the vector now (before: the old standards were
// written, or Save all was refused as changed since, and the next one wrote
// the standards over the vector set meanwhile). A calculator the user
// changed is still checked against the vector now.
func TestSaveAllUntouchedCalculator(t *testing.T) {
	bothStandards(t, saveAllUntouchedCalculator)
}

func saveAllUntouchedCalculator(t *testing.T, e *env) {
	st := e.srv.Store
	// the team's standards change while alice's editors are open
	impact := e.opened(t, "alice", "/s/Impact/edit")
	cv := e.opened(t, "alice", "/cvss/edit")
	c := e.srv.conf()
	c.CVSS.Standard = maps.Clone(c.CVSS.Standard)
	c.CVSS.Standard["AC"] = "H"
	st.SetConfig(c)
	impact.Set("body", "Reads every table.")
	before := e.commits(t)
	rec := e.do(t, "alice", "POST", saveAll, allForm(sent{"cvss", cv}, sent{"s/Impact", impact}), hxReq)
	if rec.Code != 200 || e.commits(t) != before+1 || e.lastCommit(t) != "alice|F-001: edit Impact" {
		t.Fatalf("standards changed: %d, %d commits, last %q\n%s", rec.Code, e.commits(t)-before, e.lastCommit(t), rec.Body.String())
	}
	if ref, _ := st.Finding("acme", fdir); ref.F.Meta.CVSS != "" {
		t.Fatalf("an untouched calculator wrote %q", ref.F.Meta.CVSS)
	}
	// bob sets a vector with reasons while alice's editors are open
	impact = e.opened(t, "alice", "/s/Impact/edit")
	cv = e.opened(t, "alice", "/cvss/edit")
	const vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	reasons := map[string]string{"C": "reads every table", "I": "writes every table", "A": "drops the database"}
	if err := st.UpdateCVSS("acme", fdir, vec, reasons, "", e.authorOf(wBob)); err != nil {
		t.Fatal(err)
	}
	impact.Set("body", "Reads and writes every table.")
	// All reasons pressed: an empty box is no reason
	cv.Set("allreasons", "1")
	cv.Set("reason_AV", "")
	before = e.commits(t)
	rec = e.do(t, "alice", "POST", saveAll, allForm(sent{"cvss", cv}, sent{"s/Impact", impact}), hxReq)
	b := rec.Body.String()
	if rec.Code != 200 || e.commits(t) != before+1 || e.lastCommit(t) != "alice|F-001: edit Impact" {
		t.Fatalf("a vector set meanwhile: %d, %d commits, last %q\n%s", rec.Code, e.commits(t)-before, e.lastCommit(t), b)
	}
	ref, _ := st.Finding("acme", fdir)
	if m := ref.F.Meta; m.CVSS != vec || !maps.Equal(m.CVSSReasons, reasons) || m.Severity != "critical" {
		t.Fatalf("stored %q %v %q", m.CVSS, m.CVSSReasons, m.Severity)
	}
	if tag := tagOf(b, "cvss"); !strings.Contains(tag, ` hx-swap-oob="true"`) || strings.Contains(tag, "editing") || !strings.Contains(b, vec) {
		t.Errorf("#cvss: %q\n%s", tag, b)
	}
	// a changed calculator is checked against the vector now, and drawn
	// again with what it opened with
	cv = e.opened(t, "alice", "/cvss/edit")
	if err := st.UpdateCVSS("acme", fdir, strings.Replace(vec, "/A:H", "/A:L", 1), nil, "", e.authorOf(wBob)); err != nil {
		t.Fatal(err)
	}
	cv.Set("C", "L")
	before = e.commits(t)
	rec = e.do(t, "alice", "POST", saveAll, allForm(sent{"cvss", cv}), hxReq)
	if b := rec.Body.String(); rec.Code != http.StatusConflict || e.commits(t) != before || cv.Get("opened") == "" ||
		!strings.Contains(b, `<input type="hidden" name="opened" value="`+cv.Get("opened")+`">`) {
		t.Fatalf("a changed calculator: %d, %d commits\n%s", rec.Code, e.commits(t)-before, b)
	}
}

// A paste the calculator cannot read refuses Save all as it refuses the
// calculator's Save, also when the metrics are as the editor opened:
// nothing is written, and the calculator comes back with its message
// (before: it closed, and the paste was lost in silence).
func TestSaveAllUnreadablePaste(t *testing.T) {
	e := setup(t)
	impact := e.opened(t, "alice", "/s/Impact/edit")
	cv := e.opened(t, "alice", "/cvss/edit")
	impact.Set("body", "Reads every table.")
	cv.Set("paste", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U")
	before := e.commits(t)
	rec := e.do(t, "alice", "POST", saveAll, allForm(sent{"cvss", cv}, sent{"s/Impact", impact}), hxReq)
	b := rec.Body.String()
	if rec.Code != http.StatusBadRequest || e.commits(t) != before {
		t.Fatalf("%d, %d commits\n%s", rec.Code, e.commits(t)-before, b)
	}
	if tags := oobTags(b); len(tags) != 1 || !strings.Contains(tags[0], `class="panel editing cvss" id="cvss"`) || !strings.Contains(b, `<p class="error">Could not read pasted vector: `) {
		t.Fatalf("out of band: %q\n%s", tags, b)
	}
}

// A section the team configured after the finding was made is shown Empty,
// and Edit all opens it. Left empty, Save all writes nothing for it: no
// heading is added, so a reviewer's sign-off holds and the editors close.
// Also where someone wrote the section since: the empty editor is the
// section as it opened (before: a conflict refused the whole Save all).
func TestSaveAllAbsentSectionWritesNothing(t *testing.T) {
	e := setup(t)
	c := e.srv.conf()
	c.Sections = append(slices.Clone(c.Sections), "Proof")
	e.srv.Store.SetConfig(c)
	e.toVerification(t)
	e.do(t, "bob", "POST", fpath+"/action/clear", url.Values{}, nil)
	e.wantSignedOff(t)
	eds := e.editAll(t, "carol")
	if eds[len(eds)-1].key != "s/Proof" {
		t.Fatalf("editors %v", eds)
	}
	before := e.commits(t)
	rec := e.do(t, "carol", "POST", saveAll, allForm(eds...), hxReq)
	b := rec.Body.String()
	if rec.Code != 200 || e.commits(t) != before {
		t.Fatalf("unchanged: %d, %d commits, last %q\n%s", rec.Code, e.commits(t)-before, e.lastCommit(t), b)
	}
	e.wantSignedOff(t)
	if tag := tagOf(b, "s-proof"); !strings.Contains(tag, ` hx-swap-oob="true"`) || strings.Contains(tag, "editing") {
		t.Errorf("#s-proof: %q", tag)
	}
	// bob writes the section while carol's editors are open; carol changes
	// Impact only
	eds = e.editAll(t, "carol")
	const proof = "1. Open /login."
	if err := e.srv.Store.UpdateSection("acme", fdir, "Proof", proof, "", e.authorOf(wBob)); err != nil {
		t.Fatal(err)
	}
	for _, ed := range eds {
		if ed.key == "s/Impact" {
			ed.form.Set("body", "Reads every table.")
		}
	}
	before = e.commits(t)
	rec = e.do(t, "carol", "POST", saveAll, allForm(eds...), hxReq)
	b = rec.Body.String()
	if rec.Code != 200 || e.commits(t) != before+1 || e.lastCommit(t) != "carol|F-001: edit Impact" {
		t.Fatalf("written meanwhile: %d, %d commits, last %q\n%s", rec.Code, e.commits(t)-before, e.lastCommit(t), b)
	}
	ref, _ := e.srv.Store.Finding("acme", fdir)
	if body, _ := ref.F.Section("Proof"); strings.TrimSpace(body) != proof {
		t.Fatalf("Proof %q", body)
	}
	if tag := tagOf(b, "s-proof"); !strings.Contains(tag, ` hx-swap-oob="true"`) || strings.Contains(tag, "editing") || !strings.Contains(b, "Open /login.") {
		t.Errorf("#s-proof: %q\n%s", tag, b)
	}
}

// app.js takes each part's key from its editor's own save address, past
// Save all's base: every editor's address starts there, and the key it
// leaves is one Save all reads, a section's name with spaces too (escaped
// in the address).
func TestSaveAllKeysFromTheEditors(t *testing.T) {
	e := setup(t)
	c := e.srv.conf()
	c.Sections = append(slices.Clone(c.Sections), "Steps to reproduce")
	e.srv.Store.SetConfig(c)
	base := strings.TrimSuffix(saveAll, "save-all")
	postRe := regexp.MustCompile(`<form [^>]*hx-post="([^"]*)"`)
	var eds []sent
	paths := []string{"/title/edit", "/details/edit", "/assets/edit", "/cvss/edit", "/refs/edit", "/s/Impact/edit", "/s/" + url.PathEscape("Steps to reproduce") + "/edit"}
	for _, p := range paths {
		b := e.do(t, "alice", "GET", fshort+p, nil, hxReq).Body.String()
		m := postRe.FindStringSubmatch(b)
		if m == nil || !strings.HasPrefix(html.UnescapeString(m[1]), base) {
			t.Fatalf("%s: the editor's address %q is not under %s", p, m, base)
		}
		eds = append(eds, sent{strings.TrimPrefix(html.UnescapeString(m[1]), base), editorForm(b)})
	}
	keys := []string{}
	for _, ed := range eds {
		keys = append(keys, ed.key)
	}
	if want := []string{"title", "details", "assets", "cvss", "refs", "s/Impact", "s/Steps%20to%20reproduce"}; !slices.Equal(keys, want) {
		t.Fatalf("keys %q, want %q", keys, want)
	}
	eds[6].form.Set("body", "1. Open /login.")
	before := e.commits(t)
	if rec := e.do(t, "alice", "POST", saveAll, allForm(eds...), hxReq); rec.Code != 200 || e.commits(t) != before+1 {
		t.Fatalf("save all %d, %d commits:\n%s", rec.Code, e.commits(t)-before, rec.Body.String())
	}
	ref, _ := e.srv.Store.Finding("acme", fdir)
	if body, _ := ref.F.Section("Steps to reproduce"); strings.TrimSpace(body) != "1. Open /login." {
		t.Fatalf("Steps to reproduce %q", body)
	}
}

// A locked finding refuses Save all with 403 and writes nothing; its More
// shows Edit all and Save all disabled in their places, with no key.
func TestSaveAllLocked(t *testing.T) {
	e := setup(t)
	title := e.opened(t, "alice", "/title/edit")
	title.Set("title", "Mine")
	e.toComplete(t)
	before := e.commits(t)
	if rec := e.do(t, "alice", "POST", saveAll, allForm(sent{"title", title}), hxReq); rec.Code != http.StatusForbidden || e.commits(t) != before {
		t.Fatalf("locked: %d", rec.Code)
	}
	menu := between(titleActions(t, e.do(t, "alice", "GET", fpath, nil, nil).Body.String()), `<div class="poplist">`, "</div>")
	if !strings.HasPrefix(menu, `<div class="poplist"><button type="button" id="rename" disabled>Rename</button><button type="button" id="edit-all" disabled>Edit all</button><button type="button" id="save-all" disabled>Save all</button>`) {
		t.Errorf("a locked finding's More:\n%s", menu)
	}
	if h := e.do(t, "alice", "GET", fshort+"/head", nil, hxReq).Body.String(); !strings.Contains(h, `<button type="button" id="save-all" disabled hx-swap-oob="true">Save all</button>`) {
		t.Errorf("the head of a locked finding:\n%s", h)
	}
}

// More holds Edit all (Shift+E) and Save all (Ctrl+Shift+S) after Rename,
// each in its place; the head sends them along as it sends Rename, so they
// follow a lock. keys.js presses them (the menu may be closed), and the ?
// list names both where they are.
func TestMoreEditAllSaveAll(t *testing.T) {
	e := setup(t)
	menu := between(titleActions(t, e.do(t, "alice", "GET", fpath, nil, nil).Body.String()), `<div class="poplist">`, "</div>")
	want := `<div class="poplist"><button type="button" id="rename" hx-get="` + titleEdit + `" hx-target="#fhead" hx-swap="outerHTML">Rename</button>` +
		`<button type="button" id="edit-all" aria-keyshortcuts="Shift+E">Edit all</button>` +
		`<button type="button" id="save-all" hx-post="` + saveAll + `" hx-swap="none" hx-disabled-elt="this" aria-keyshortcuts="Control+Shift+S">Save all</button>`
	if !strings.HasPrefix(menu, want) {
		t.Errorf("More:\n%s", menu)
	}
	h := e.do(t, "alice", "GET", fshort+"/head", nil, hxReq).Body.String()
	for _, w := range []string{`<button type="button" id="edit-all" aria-keyshortcuts="Shift+E" hx-swap-oob="true">Edit all</button>`,
		`<button type="button" id="save-all" hx-post="` + saveAll + `" hx-swap="none" hx-disabled-elt="this" aria-keyshortcuts="Control+Shift+S" hx-swap-oob="true">Save all</button>`} {
		if !strings.Contains(h, w) {
			t.Errorf("the head lacks %s:\n%s", w, h)
		}
	}
	js := e.do(t, "alice", "GET", "/static/keys.js", nil, nil).Body.String()
	wantAll(t, "keys.js", js, "if (key === 'Control+Shift+S') {", "document.getElementById('save-all')",
		"if (key === 'Shift+E' && yarsEditAllKey()) { evt.preventDefault(); return; }", "function yarsEditAllKey()")
	if s, c := strings.Index(js, "if (key === 'Control+Shift+S') {"), strings.Index(js, "if (key === 'Control+S') {"); s < 0 || s > c {
		t.Error("Ctrl+Shift+S is not taken before Ctrl+S")
	}
	if s, f := strings.Index(js, "if (key === 'Shift+E' && yarsEditAllKey())"), strings.Index(js, "if (yarsRowFire(key) || yarsFire(key)"); s < 0 || s > f {
		t.Error("Shift+E is left to yarsFire, which skips a closed menu")
	}
	d := between(e.do(t, "alice", "GET", fpath, nil, nil).Body.String(), `id="keys"`, "</dialog>")
	wantAll(t, "the ? list", d, `<div class="krow" data-keys-for="Shift+E"><dt><kbd>Shift+E</kbd></dt><dd>Edit all</dd></div>`,
		`<div class="krow" data-keys-for="Control+Shift+S"><dt><kbd>Ctrl+Shift+S</kbd></dt><dd>Save all</dd></div>`)
}

// app.js sends Save all's editors: each open editor's form under its part's
// key, but not a section in conflict (its Save is disabled until Keep mine
// or Take theirs); nothing open, nothing sent. Edit all presses each closed
// editor's Edit (and Rename) with their autofocus dropped, so the page stays
// where it is, and gives the focus only to a field on screen: the selected
// panel's editor's first, else the first editor's on screen, never one out
// of view. The drafts of the sent editors go once the answer is a 2xx, but
// one an editor still offers (TestSaveAllKeepsOfferedDraft).
func TestSaveAllScript(t *testing.T) {
	e := setup(t)
	app := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	wantAll(t, "app.js", app, "function yarsSaveAllForms(btn)", "form#fhead.editing, .finding-main [data-kpanel].editing:not(.conflict) form[data-guard]",
		"evt.detail.formData.append('part', part);", "evt.detail.formData.append(part + '/' + k, v);", "if (!forms.length) { evt.preventDefault(); return; }",
		"function yarsEditAll()", `.finding-main [data-kpanel]:not(.editing) button[aria-keyshortcuts~="E"]:not(:disabled)`,
		"removeAttribute('autofocus')", "var forms = yarsSaveAllForms(el);", "evt.detail.xhr.yarsDraftKeys = forms.filter(")
	j := strings.Index(app, "if (!x || !x.yarsAll) return;")
	if j < 0 {
		t.Fatal("app.js: no focus after Edit all")
	}
	focus := app[j : j+strings.Index(app[j:], "\n});")]
	wantAll(t, "Edit all's focus", focus, "'.finding-main [data-kpanel][data-sel].editing'", "'#fhead.editing, .finding-main [data-kpanel].editing'",
		"if (f && yarsOnScreen(f)) { f.focus({preventScroll: true}); return; }",
		// once: a later answer leaves the focus where the user or an earlier one put it
		"if (a && a !== document.body && a !== yarsAllFrom) return;")
	wantAll(t, "app.js", app, "yarsAllFrom = document.activeElement;")
	wantAll(t, "app.js", app, "function yarsOnScreen(el)", "document.querySelector('.topbar')")
	i := strings.LastIndex(app, "'htmx:afterRequest'")
	fn := app[i : i+strings.Index(app[i:], "\n});")]
	if !strings.Contains(fn, "x.yarsDraftKeys") || !strings.Contains(fn, "status < 200") {
		t.Errorf("Save all's drafts are not dropped on a 2xx:\n%s", fn)
	}
}

// Save all drops the drafts of the editors it sends, but not one an editor
// still offers (Restore shown) with nothing typed over it: that editor
// writes nothing, and the draft is offered again when it opens. An offered
// draft goes when it is typed over, or on its editor's own Save or Cancel
// (before: Save all removed it too).
func TestSaveAllKeepsOfferedDraft(t *testing.T) {
	e := setup(t)
	app := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	i := strings.Index(app, "if (el.id === 'save-all') {")
	if i < 0 {
		t.Fatal("app.js: Save all's drafts are not taken")
	}
	wantAll(t, "Save all's drafts", app[i:i+strings.Index(app[i:], "\n  }\n")], "forms.forEach(function (form) { clearTimeout(form.yarsDraftT); });",
		"evt.detail.xhr.yarsDraftKeys = forms.filter(function (form) { return !yarsDraftOffered(form); }).map(yarsDraftKey);")
	j := strings.Index(app, "function yarsDraftOffered(form) {")
	if j < 0 {
		t.Fatal("app.js: no yarsDraftOffered")
	}
	wantAll(t, "yarsDraftOffered", app[j:j+strings.Index(app[j:], "\n}\n")], "form.querySelector('[data-draft-restore]')",
		"return !!b && !b.classList.contains('invisible') && !yarsDirty(form);")
	// every editor Save all sends has the Restore that offers its draft
	for _, p := range []string{"/details/edit", "/assets/edit", "/cvss/edit", "/refs/edit", "/s/Impact/edit"} {
		if b := e.do(t, "alice", "GET", fshort+p, nil, hxReq).Body.String(); !strings.Contains(b, `<button type="button" class="btn secondary sm w96 invisible" data-draft-restore>Restore</button>`) {
			t.Errorf("%s has no Restore:\n%s", p, b)
		}
	}
}

// A refused Save all brings back only the refused editors, and the Details,
// assets and CVSS editors have no autofocus: app.js gives the first refused
// editor (top down) the focus on its first field, scrolled into view, so its
// message is seen wherever the page was. The answer carries the refused
// editors only, so an editor it swapped in is a refused one.
func TestSaveAllRefusedFocus(t *testing.T) {
	e := setup(t)
	app := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	wantAll(t, "app.js", app, "evt.detail.xhr.yarsSaveAll = true;")
	i := strings.Index(app, "if (!x || !x.yarsSaveAll ")
	if i < 0 {
		t.Fatal("app.js: Save all's swapped editors are not kept")
	}
	wantAll(t, "the swap", app[i:i+strings.Index(app[i:], "\n});")], "el.matches('#fhead.editing, [data-kpanel].editing')", "(x.yarsRefused = x.yarsRefused || []).push(el);")
	j := strings.Index(app, "if (!x || !x.yarsRefused || x.yarsRefusedSeen) return;")
	if j < 0 {
		t.Fatal("app.js: no focus after a refused Save all")
	}
	wantAll(t, "the focus", app[j:j+strings.Index(app[j:], "\n});")], "x.yarsRefusedSeen = true;",
		"document.querySelectorAll('#fhead.editing, .finding-main [data-kpanel].editing')", "x.yarsRefused.indexOf(ed) >= 0", "if (f) f.focus();")
	// the answer: only the refused editor, out of view or not
	assets := e.opened(t, "alice", "/assets/edit")
	impact := e.opened(t, "alice", "/s/Impact/edit")
	assets.Set("host_0", "app.example")
	assets.Set("port_0", "99999")
	impact.Set("body", "Reads every table.")
	rec := e.do(t, "alice", "POST", saveAll, allForm(sent{"assets", assets}, sent{"s/Impact", impact}), hxReq)
	if tags := oobTags(rec.Body.String()); rec.Code != http.StatusBadRequest || len(tags) != 1 || !strings.Contains(tags[0], `class="panel editing" id="assets"`) {
		t.Fatalf("refused: %d %q", rec.Code, tags)
	}
}

// Save all ends the presence of the sections it sent, as their Save does.
func TestSaveAllEndsPresence(t *testing.T) {
	e := setup(t)
	impact := e.opened(t, "alice", "/s/Impact/edit")
	if p := e.do(t, "bob", "GET", fpath+"/s/Impact?live=1", nil, nil).Body.String(); !strings.Contains(p, "alice") {
		t.Fatalf("no presence:\n%s", p)
	}
	impact.Set("body", "New impact.")
	if rec := e.do(t, "alice", "POST", saveAll, allForm(sent{"s/Impact", impact}), hxReq); rec.Code != 200 {
		t.Fatalf("save all %d", rec.Code)
	}
	if p := e.do(t, "bob", "GET", fpath+"/s/Impact?live=1", nil, nil).Body.String(); strings.Contains(p, "alice") {
		t.Fatalf("presence after Save all:\n%s", p)
	}
}

// A part the finding has no editor for is not found; nothing is written.
func TestSaveAllUnknownPart(t *testing.T) {
	e := setup(t)
	title := e.opened(t, "alice", "/title/edit")
	title.Set("title", "Mine")
	before := e.commits(t)
	for _, key := range []string{"s/Nowhere", "head", "s/"} {
		if rec := e.do(t, "alice", "POST", saveAll, allForm(sent{"title", title}, sent{key, url.Values{"body": {"x"}}}), hxReq); rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d", key, rec.Code)
		}
	}
	if e.commits(t) != before {
		t.Fatal("an unknown part wrote")
	}
}

// A Save all whose form the server cannot read (the fields of an assets
// editor of 2,500 rows, more than it reads; the editor no longer opens on
// such a list) is refused with 422 and writes nothing, so the page keeps
// every editor's draft: it drops them on a 2xx only (before: 200 with
// nothing written, and the drafts went).
func TestSaveAllUnreadableForm(t *testing.T) {
	e := setup(t)
	stored := e.longAssets(t, 2500)
	title := e.opened(t, "alice", "/title/edit")
	title.Set("title", "Mine")
	before := e.commits(t)
	rec := e.do(t, "alice", "POST", saveAll, allForm(sent{"title", title}, sent{"assets", e.sentAssets(t)}), hxReq)
	if rec.Code != http.StatusUnprocessableEntity || e.commits(t) != before || len(stored()) != 2500 {
		t.Fatalf("%d, %d commits, %d rows", rec.Code, e.commits(t)-before, len(stored()))
	}
	if ref, _ := e.srv.Store.Finding("acme", fdir); ref.F.Meta.Title != "SQL injection" {
		t.Fatalf("title %q", ref.F.Meta.Title)
	}
}

// Save all sends the whole text of every open editor, so it has a body cap
// of its own, 16 MiB, above the 2 MiB of one editor's Save: sections that
// each save alone and together pass 2 MiB save in one Save all (before: 413).
// A body over 16 MiB is refused with 413, which the page shows as a toast
// and which keeps the drafts, and nothing is written.
func TestSaveAllOwnBodyLimit(t *testing.T) {
	e := setup(t)
	ref, err := e.srv.Store.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	names := e.srv.sectionNames(ref)
	if len(names) < 3 {
		t.Fatalf("sections %q", names)
	}
	// about 880 KB each once URL-encoded (a line break is %0A)
	dump := strings.Repeat("GET /search?q=1 HTTP/1.1\n", 35000)
	var eds []sent
	for _, name := range names[:3] {
		key := "s/" + url.PathEscape(name)
		f := e.opened(t, "alice", "/"+key+"/edit")
		f.Set("body", dump+name+".")
		eds = append(eds, sent{key, f})
	}
	if size := len(allForm(eds...).Encode()); size <= formMax || size > saveAllMax {
		t.Fatalf("the form is %d bytes", size)
	}
	before := e.commits(t)
	if rec := e.do(t, "alice", "POST", saveAll, allForm(eds...), hxReq); rec.Code != 200 || e.commits(t) != before+1 {
		t.Fatalf("Save all of %d bytes: %d, %d commits\n%.300s", len(allForm(eds...).Encode()), rec.Code, e.commits(t)-before, rec.Body.String())
	}
	ref, _ = e.srv.Store.Finding("acme", fdir)
	for _, name := range names[:3] {
		if body, _ := ref.F.Section(name); !strings.HasSuffix(strings.TrimSpace(body), name+".") {
			t.Errorf("%s was not saved", name)
		}
	}
	// over 16 MiB: 413, nothing written
	impact := e.opened(t, "alice", "/s/Impact/edit")
	impact.Set("body", strings.Repeat("x", saveAllMax))
	before = e.commits(t)
	if rec := e.do(t, "alice", "POST", saveAll, allForm(sent{"s/Impact", impact}), hxReq); rec.Code != http.StatusRequestEntityTooLarge || !strings.Contains(rec.Body.String(), "larger than 16 MiB") || e.commits(t) != before {
		t.Fatalf("over the cap: %d %q, %d commits", rec.Code, rec.Body.String(), e.commits(t)-before)
	}
}

// After Save all each editor's own Save still writes its part in a commit
// of its own.
func TestOwnSaveAfterSaveAll(t *testing.T) {
	e := setup(t)
	title := e.opened(t, "alice", "/title/edit")
	assets := e.opened(t, "alice", "/assets/edit")
	title.Set("title", "Mine")
	assets.Set("host_0", "app.example")
	if rec := e.do(t, "alice", "POST", saveAll, allForm(sent{"title", title}, sent{"assets", assets}), hxReq); rec.Code != 200 {
		t.Fatalf("save all %d", rec.Code)
	}
	ref, _ := e.srv.Store.Finding("acme", fdir)
	impact, _ := ref.F.Section("Impact")
	before := e.commits(t)
	saves := []struct {
		path string
		form url.Values
		msg  string
	}{
		{"/title", url.Values{"title": {"Mine again"}, "base": {store.TitleHash(ref.F.Meta)}}, "edit title"},
		{"/assets", url.Values{"n": {"1"}, "host_0": {"db.example"}, "base": {store.AssetsHash(ref.F.Meta)}}, "edit assets"},
		{"/s/Impact", url.Values{"body": {"Own save."}, "base": {store.BodyHash(impact)}}, "edit Impact"},
	}
	for i, s := range saves {
		if rec := e.do(t, "alice", "POST", fshort+s.path, s.form, hxReq); rec.Code != 200 || e.commits(t) != before+i+1 || e.lastCommit(t) != "alice|F-001: "+s.msg {
			t.Errorf("%s: %d, last %q", s.path, rec.Code, e.lastCommit(t))
		}
	}
}
