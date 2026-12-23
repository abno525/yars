package web

import (
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// drawnStruct is what the browser sends of the structure page b.
func drawnStruct(t *testing.T, b string) url.Values {
	t.Helper()
	if !strings.Contains(b, `<form class="structform"`) {
		t.Fatalf("no structure form:\n%s", b)
	}
	v := editorForm(between(b, `<form class="structform"`, "</form>"))
	v.Del("appendix") // no box is ticked
	return v
}

// stdsOf are the usual values a structure form holds.
func stdsOf(v url.Values) map[string]string {
	out := map[string]string{}
	for k := range v {
		if key, ok := strings.CutPrefix(k, "std_"); ok && v.Get(k) != "-" {
			out[key] = v.Get(k)
		}
	}
	return out
}

// stdRows is how many metrics the CVSS panel of the structure page has.
func stdRows(b string) int {
	return strings.Count(between(b, `id="struct-cvss"`, "</section>"), `<div class="seg stdseg">`)
}

// scoreIn saves version on Admin › Structure, as dora picks it there.
func (e *env) scoreIn(t *testing.T, version string) {
	t.Helper()
	v := drawnStruct(t, e.do(t, "dora", "GET", "/admin/structure", nil, nil).Body.String())
	v.Set("version", version)
	_, b := e.structPost(t, v, "")
	e.structSave(t, drawnStruct(t, b))
	if got := e.srv.conf().CVSS.Version; got != version {
		t.Fatalf("the server scores in %s, want %s", got, version)
	}
}

// A pick of the other CVSS version draws its metrics and writes nothing; the
// picks that mean the same there stay. Back at the saved one the page has the
// saved values. Save writes it.
func TestStructureVersion(t *testing.T) {
	e := setup(t)
	usualCIA(e)
	c := e.srv.conf()
	e.structSave(t, e.structForm())
	saved := maps.Clone(c.CVSS.Standard)
	file := func() string {
		b, err := os.ReadFile(filepath.Join(e.dir, ".yars", "config.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	was := file()
	page := e.do(t, "dora", "GET", "/admin/structure", nil, nil).Body.String()
	form := drawnStruct(t, page)
	if form.Get("drawn") != "3.1" || form.Get("version") != "3.1" || stdRows(page) != 8 || !maps.Equal(stdsOf(form), saved) {
		t.Fatalf("the page: %d metrics, %v", stdRows(page), form)
	}

	form = with(form, "version", "4.0", "std_AV", "A", "std_PR", "-", "std_UI", "R", "new_section", "Notes")
	code, b := e.structPost(t, form, "")
	picked := drawnStruct(t, b)
	want := map[string]string{"AV": "A", "AC": "L", "AT": "N", "UI": "N"} // none for PR, 4.0 has no UI:R
	if code != 200 || stdRows(b) != 11 || !maps.Equal(stdsOf(picked), want) || picked.Get("drawn") != "4.0" || picked.Get("version") != "4.0" || changes(b) != "1 change" {
		t.Fatalf("4.0 picked: %d, %d metrics, %q, %v", code, stdRows(b), changes(b), picked)
	}
	// a pick there is a change of the same one
	_, b = e.structPost(t, with(picked, "std_SC", "N"), "")
	if v := drawnStruct(t, b); v.Get("std_SC") != "N" || changes(b) != "1 change" {
		t.Fatalf("a value of 4.0: %q %v", changes(b), v)
	}
	// and back
	_, b = e.structPost(t, with(picked, "version", "3.1"), "")
	if v := drawnStruct(t, b); stdRows(b) != 8 || !maps.Equal(stdsOf(v), saved) || changes(b) != "" {
		t.Fatalf("back at 3.1: %d metrics, %q, %v", stdRows(b), changes(b), v)
	}

	// a version there is none of, and a wrong value: refused, nothing written
	if code, b := e.structPost(t, with(picked, "version", "9.9"), "save"); code != http.StatusBadRequest || stdRows(b) != 8 {
		t.Errorf("9.9 saved: %d, %d metrics", code, stdRows(b))
	}
	if code, b := e.structPost(t, with(picked, "version", "9.9"), ""); code != 200 || stdRows(b) != 8 {
		t.Errorf("9.9 drawn: %d, %d metrics", code, stdRows(b))
	}
	if code, b := e.structPost(t, with(picked, "std_AV", "Q"), "save"); code != http.StatusBadRequest || !strings.Contains(b, "cvss.standard AV: invalid value") {
		t.Errorf("std_AV=Q: %d %s", code, between(b, `class="pstate error"`, "</span>"))
	}
	if file() != was {
		t.Fatalf("written before Save:\n%s", file())
	}

	e.structSave(t, picked)
	if c := e.srv.conf().CVSS; c.Version != "4.0" || !maps.Equal(c.Standard, want) {
		t.Fatalf("saved %+v", c)
	}
	b = e.do(t, "dora", "GET", "/admin/structure", nil, nil).Body.String()
	if v := drawnStruct(t, b); v.Get("version") != "4.0" || stdRows(b) != 11 || changes(b) != "" {
		t.Fatalf("the saved page: %q %v", changes(b), v)
	}
	noInline(t, "structure", b)
}

// Without the script a pick is saved as the page has it, with the metrics of
// the version it was drawn in.
func TestStructureVersionSavedAtOnce(t *testing.T) {
	e := setup(t)
	form := drawnStruct(t, e.do(t, "dora", "GET", "/admin/structure", nil, nil).Body.String())
	e.structSave(t, with(form, "version", "4.0", "std_AV", "L"))
	want := config.DefaultStandard("4.0")
	want["AV"] = "L"
	if c := e.srv.conf().CVSS; c.Version != "4.0" || !maps.Equal(c.Standard, want) {
		t.Fatalf("saved %+v", c)
	}
}

// The Version select draws the CVSS panel again and the count of changes, and
// nothing else: what is typed in the other panels stays.
func TestStructureVersionSelect(t *testing.T) {
	e := setup(t)
	b := e.do(t, "dora", "GET", "/admin/structure", nil, nil).Body.String()
	want := map[string]string{"name": "version", "data-choose": "", "hx-post": "/admin/structure", "hx-trigger": "yars:choose", "hx-include": "closest form",
		"hx-target": "#struct-cvss", "hx-select": "#struct-cvss", "hx-select-oob": "#struct-changes", "hx-swap": "outerHTML"}
	got := tagAttrs(tagOf(b, "cvss-version"))
	for k, v := range want {
		if have, ok := got[k]; !ok || have != v {
			t.Errorf("%s=%q, want %q", k, have, v)
		}
	}
	if tag := tagOf(b, "struct-cvss"); !strings.HasPrefix(tag, `<section class="panel"`) {
		t.Errorf("the panel: %s", tag)
	}
	if tag := tagOf(b, "struct-changes"); !strings.Contains(tag, "chgslot") {
		t.Errorf("the count: %s", tag)
	}
	versions := optionRe.FindAllString(between(b, `id="cvss-version"`, "</select>"), -1)
	if len(versions) != len(cvss.Versions()) || versions[0] != `<option value="3.1" selected>` {
		t.Errorf("the versions: %q", versions)
	}
}

// Non-standard counts the vectors of the version shown: the usual values say
// nothing of the others.
func TestStructureNonStandardByVersion(t *testing.T) {
	e := has40(t)
	e.addTemplate(t, "hsts", "Missing HSTS header")
	count := func(version, key, val string) string {
		t.Helper()
		v := drawnStruct(t, e.do(t, "dora", "GET", "/admin/structure", nil, nil).Body.String())
		_, b := e.structPost(t, with(v, "version", version), "")
		_, b = e.structPost(t, with(drawnStruct(t, b), "std_"+key, val), "")
		row := between(b, `<td class="mono">`+key+`</td>`, "</tr>")
		return between(row, `<td class="num">`, "</td>")
	}
	if got := count("4.0", "AV", "P"); !strings.HasSuffix(got, `<span class="badge">1</span>`) {
		t.Errorf("4.0: %s", got)
	}
	if got := count("3.1", "AV", "P"); !strings.HasSuffix(got, `<span class="badge0">0</span>`) {
		t.Errorf("3.1: %s", got)
	}
}

// A new version changes no finding: no file, no sign-off and no commit in any
// engagement, there and back.
func TestVersionSwitchWritesNoFinding(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	e.rated(t)
	e.toComplete(t)
	for _, id := range []string{"draft", "review", "old"} {
		if err := st.CreateEngagement(store.Engagement{ID: id, Name: id}, e.authorOf(wAlice)); err != nil {
			t.Fatal(err)
		}
		if err := st.DB().AddMembers(id, "alice", "bob"); err != nil {
			t.Fatal(err)
		}
		ref, err := st.CreateFinding(id, "XSS", e.authorOf(wAlice))
		if err != nil {
			t.Fatal(err)
		}
		if err := st.UpdateCVSS(id, ref.Dir, vec81, map[string]string{"AC": "a race", "C": "c", "I": "i", "A": "a"}, "", e.authorOf(wAlice)); err != nil {
			t.Fatal(err)
		}
	}
	// a 4.0 vector from before, with a severity of its own
	ref, err := st.Finding("draft", "1")
	if err != nil {
		t.Fatal(err)
	}
	if err := ref.F.SetMeta("cvss", vec40a); err != nil {
		t.Fatal(err)
	}
	if err := ref.F.SetMeta("severity", notRating(vec40a)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.dir, "engagements", "draft", "findings", ref.Dir, "finding.md"), ref.F.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", filepath.Join(e.dir, "engagements", "draft"), "-c", "user.name=x", "-c", "user.email=x@x", "commit", "-qam", "push").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if err := st.SetReviewers("review", "F-001-xss", []string{"bob"}, wAlice); err != nil {
		t.Fatal(err)
	}
	if err := st.Transition("review", "F-001-xss", workflow.Submit, "", wAlice); err != nil {
		t.Fatal(err)
	}
	if err := st.Transition("review", "F-001-xss", workflow.Clear, "", wBob); err != nil {
		t.Fatal(err)
	}
	if err := st.Archive("old", wDora); err != nil {
		t.Fatal(err)
	}

	type state struct {
		head, tree string
		meta       finding.Meta
		sev, score string
	}
	now := func() map[string]state {
		t.Helper()
		out := map[string]state{}
		for _, id := range []string{"acme", "draft", "review", "old"} {
			dir := filepath.Join(e.dir, "engagements", id)
			git := func(args ...string) string {
				t.Helper()
				b, err := exec.Command("git", append([]string{"-C", dir}, args...)...).Output()
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			ref, err := st.Finding(id, "1")
			if err != nil {
				t.Fatal(err)
			}
			out[id] = state{git("rev-parse", "HEAD"), git("status", "--porcelain"), ref.F.Meta, store.SeverityOf(ref.F.Meta), scoreOf(t, ref.F.Meta.CVSS)}
		}
		return out
	}
	before := now()
	if s := before["review"].meta; s.Status != "verification" || !slices.Equal(s.ClearedBy, []string{"bob"}) || before["acme"].meta.Status != "complete" || before["draft"].sev != notRating(vec40a) {
		t.Fatalf("the fixture: %+v", before)
	}
	for _, version := range []string{"4.0", "3.1"} {
		e.scoreIn(t, version)
		for id, s := range now() {
			b := before[id]
			if s.head != b.head || s.tree != b.tree || s.sev != b.sev || s.score != b.score || s.meta.Status != b.meta.Status || !slices.Equal(s.meta.ClearedBy, b.meta.ClearedBy) || s.meta.CVSS != b.meta.CVSS || !maps.Equal(s.meta.CVSSReasons, b.meta.CVSSReasons) {
				t.Errorf("%s in %s: %+v, was %+v", id, version, s, b)
			}
		}
		if b := e.do(t, "alice", "GET", "/e/review/f/001", nil, nil).Body.String(); !strings.Contains(b, scoreOf(t, vec81)) || !strings.Contains(b, "CVSS 3.1 <code") {
			t.Errorf("%s: the page of a 3.1 vector lost its score", version)
		}
	}
}
