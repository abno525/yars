package web

import (
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/history"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// pushMerge puts a merge on acme's repository as a push does: dora changes
// the file as it was before the last commit (side), and the merge with the
// last commit holds what merged makes of that one's file.
func pushMerge(t *testing.T, e *env, side, merged func(string) string) {
	t.Helper()
	ed := filepath.Join(e.dir, "engagements", "acme")
	p := filepath.Join(ed, "findings", fdir, "finding.md")
	e.srv.Store.ReceivePush("acme", wAlice, func() {
		now := time.Now()
		git := func(after time.Duration, args ...string) {
			when := now.Add(after).Format(time.RFC3339)
			c := exec.Command("git", append([]string{"-C", ed, "-c", "user.name=dora", "-c", "user.email=dora@acme.example", "-c", "commit.gpgsign=false"}, args...)...)
			c.Env = append(os.Environ(), "GIT_AUTHOR_DATE="+when, "GIT_COMMITTER_DATE="+when)
			if out, err := c.CombinedOutput(); err != nil {
				t.Errorf("git %v: %v\n%s", args, err, out)
			}
		}
		edit := func(f func(string) string) {
			b, err := os.ReadFile(p)
			if err == nil {
				err = os.WriteFile(p, []byte(f(string(b))), 0o644)
			}
			if err != nil {
				t.Error(err)
			}
		}
		git(0, "checkout", "-q", "-b", "side", "HEAD~1")
		edit(side)
		git(time.Minute, "commit", "-qam", "F-001: edit in a clone")
		git(0, "checkout", "-q", "-")
		git(0, "merge", "-q", "-s", "ours", "--no-commit", "--no-ff", "side")
		edit(merged)
		git(2*time.Minute, "commit", "-qam", "merge")
	})
}

// inDescription adds a line at the top of the Description section.
func inDescription(line string) func(string) string {
	return func(f string) string {
		return strings.Replace(f, "## Description\n", "## Description\n\n"+line+"\n", 1)
	}
}

// websiteEdit is alice's edit of Impact on the website.
func websiteEdit(t *testing.T, e *env, text string) {
	t.Helper()
	if err := e.srv.Store.UpdateSection("acme", fdir, "Impact", text, "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
}

// diffOf is the diff panel of a history page.
func diffOf(t *testing.T, e *env, user, url string) string {
	t.Helper()
	return between(e.do(t, user, "GET", url, nil, nil).Body.String(), `class="panel hdiff"`, `</section>`)
}

// hasLine reports whether a diff holds text as an added ("add") or a removed
// ("del") line.
func hasLine(diff, class, text string) bool {
	for _, ln := range strings.Split(diff, `<div class="ln `) {
		if strings.HasPrefix(ln, class+`"`) && strings.Contains(ln, `<span class="ltext">`+text+`</span>`) {
			return true
		}
	}
	return false
}

// After a pushed merge each row names what its own commit changed. Before, a
// commit was compared with the other side's, so its diff removed a
// colleague's edit.
func TestHistoryOfAPushedMerge(t *testing.T) {
	e := setup(t)
	websiteEdit(t, e, "From the website.")
	pushMerge(t, e, inDescription("From the clone."), inDescription("From the clone."))
	b := e.do(t, "alice", "GET", fshort+"/history", nil, nil).Body.String()
	for _, row := range []string{
		`<strong>dora</strong> <span class="evact">edited Description</span>`,
		`<strong>alice</strong> <span class="evact">edited Impact</span>`,
	} {
		if !strings.Contains(b, row) {
			t.Errorf("no row %s:\n%s", row, between(b, `class="evlist`, `</section>`))
		}
	}
	ref, err := e.srv.Store.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	vs, err := e.srv.versions(ref)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(vs, func(v history.Version) bool { return v.Author == "dora" })
	if i < 0 {
		t.Fatalf("no commit by dora: %+v", vs)
	}
	if d := diffOf(t, e, "alice", fshort+"/history?ev="+vs[i].Hash); !strings.Contains(d, "From the clone.") || strings.Contains(d, "From the website.") {
		t.Errorf("the clone's commit:\n%s", d)
	}
}

// Since my sign-off ends at the file as it is now, with what only the merge
// wrote; and a text the merge wrote, once signed, is found again.
func TestSinceSignOffAfterAPushedMerge(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	clear := func() {
		t.Helper()
		if err := st.Transition("acme", fdir, workflow.Clear, "", wBob); err != nil {
			t.Fatal(err)
		}
	}
	e.toVerification(t)
	clear()
	websiteEdit(t, e, "From the website.")
	pushMerge(t, e, inDescription("From the clone."), func(f string) string {
		return inDescription("From the clone.")(strings.Replace(f, "From the website.", "From the website.\nOnly in the merge.", 1))
	})
	d := diffOf(t, e, "bob", sinceURL)
	for _, text := range []string{"From the website.", "Only in the merge.", "From the clone."} {
		if !hasLine(d, "add", text) {
			t.Errorf("since the sign-off lacks %q:\n%s", text, d)
		}
	}
	if hasLine(d, "del", "From the website.") {
		t.Errorf("since the sign-off removes the website's edit:\n%s", d)
	}
	clear()
	websiteEdit(t, e, "After the merge.")
	if d := diffOf(t, e, "bob", sinceURL); !strings.Contains(d, "After the merge.") || strings.Contains(d, "From the clone.") {
		t.Errorf("since the sign-off of the merge:\n%s", d)
	}
}

// A conflict names who changed the section, not the newest commit of the
// other side of a merge.
func TestConflictAfterAPushedMerge(t *testing.T) {
	e := setup(t)
	websiteEdit(t, e, "From the website.")
	pushMerge(t, e, inDescription("From the clone."), inDescription("From the clone."))
	rec := e.do(t, "bob", "POST", fpath+"/s/Impact", url.Values{"body": {"mine"}, "base": {"0000000000000000"}}, nil)
	if b := rec.Body.String(); rec.Code != http.StatusConflict || !strings.Contains(b, "Changed by alice") {
		t.Errorf("conflict %d:\n%s", rec.Code, between(b, "Changed by", "<"))
	}
}

// A merge that drops an edit brings the text before it back: that is nobody's
// change, and not one of who wrote the text first.
func TestConflictAfterAMergeThatDropsAnEdit(t *testing.T) {
	e := setup(t)
	websiteEdit(t, e, "Written first.")
	websiteEdit(t, e, "From the website.")
	pushMerge(t, e, inDescription("From the clone."), func(f string) string {
		return inDescription("From the clone.")(strings.Replace(f, "From the website.", "Written first.", 1))
	})
	rec := e.do(t, "bob", "POST", fpath+"/s/Impact", url.Values{"body": {"mine"}, "base": {"0000000000000000"}}, nil)
	if b := rec.Body.String(); rec.Code != http.StatusConflict || strings.Contains(b, "Changed by") {
		t.Errorf("conflict %d, a name for the text the merge brought back: %s", rec.Code, between(b, "Changed by", "<"))
	}
}

// pushEdits puts one commit of bob on acme's repository for each edit of the
// finding's file, all in one push.
func pushEdits(t *testing.T, e *env, edits ...func(string) string) {
	t.Helper()
	ed := filepath.Join(e.dir, "engagements", "acme")
	p := filepath.Join(ed, "findings", fdir, "finding.md")
	e.srv.Store.ReceivePush("acme", wBob, func() {
		for i, edit := range edits {
			b, err := os.ReadFile(p)
			if err == nil {
				err = os.WriteFile(p, []byte(edit(string(b))), 0o644)
			}
			if err != nil {
				t.Error(err)
			}
			c := exec.Command("git", "-C", ed, "-c", "user.name=bob", "-c", "user.email=bob@acme.example", "-c", "commit.gpgsign=false", "commit", "-qam", "push "+strconv.Itoa(i+1))
			if out, err := c.CombinedOutput(); err != nil {
				t.Errorf("git commit: %v\n%s", err, out)
			}
		}
	})
}

// A push may hold a version that does not parse, or one whose sections can't
// be told apart, and the commit that repairs it. Neither changed Impact: a
// conflict names who wrote the text, History gives the two their subjects and
// shows the lines they changed, with nothing to restore.
func TestConflictSkipsBrokenVersion(t *testing.T) {
	for name, brk := range map[string]func(string) string{
		"no parse":        func(f string) string { return strings.TrimPrefix(f, "---\n") },
		"an open fence":   inDescription("```"),
		"a section twice": func(f string) string { return strings.Replace(f, "## Description\n", "## Impact\n## Description\n", 1) },
	} {
		e := setup(t)
		websiteEdit(t, e, "From the website.")
		good := ""
		pushEdits(t, e,
			func(f string) string { good = f; return brk(f) },
			func(string) string { return good })
		rec := e.do(t, "dora", "POST", fpath+"/s/Impact", url.Values{"body": {"mine"}, "base": {"0000000000000000"}}, nil)
		if b := rec.Body.String(); rec.Code != http.StatusConflict || !strings.Contains(b, "Changed by alice") || !strings.Contains(b, `<h3 title="alice">`) {
			t.Errorf("%s: conflict %d: %s\n%s", name, rec.Code, between(b, "Changed by", "<"), between(b, `<h3 title=`, "</h3>"))
		}
		b := e.do(t, "dora", "GET", fshort+"/history", nil, nil).Body.String()
		for _, row := range []string{
			`<strong>bob</strong> <span class="evact">push 2</span>`,
			`<strong>bob</strong> <span class="evact">push 1</span>`,
			`<strong>alice</strong> <span class="evact">edited Impact</span>`,
		} {
			if !strings.Contains(b, row) {
				t.Errorf("%s: no row %s:\n%s", name, row, between(b, `class="evlist`, `</section>`))
			}
		}
		ref, err := e.srv.Store.Finding("acme", fdir)
		if err != nil {
			t.Fatal(err)
		}
		vs, err := e.srv.versions(ref)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range vs[:2] {
			d := diffOf(t, e, "dora", fshort+"/history?ev="+v.Hash)
			if !strings.Contains(d, `<span class="lop"></span><span class="ltext">From the website.</span>`) {
				t.Errorf("%s, %s: alice's text as bob's change:\n%s", name, v.Subject, d)
			}
			if strings.Count(d, `class="dhead`) != 1 || strings.Contains(d, "/history/restore") {
				t.Errorf("%s, %s: not one block without Restore:\n%s", name, v.Subject, d)
			}
		}
		cur, _ := ref.F.Section("Impact")
		if rec := e.do(t, "dora", "POST", fshort+"/history/restore", url.Values{"ev": {vs[1].Hash}, "section": {"Impact"}, "base": {store.BodyHash(cur)}}, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "that version can't be read") {
			t.Errorf("%s: restored from the broken version: %d", name, rec.Code)
		}
	}
}

// A finding that has a section twice from long ago is read by its first one,
// now and then: a conflict there still names who changed it.
func TestConflictOnADoubleSection(t *testing.T) {
	e := setup(t)
	pushEdits(t, e,
		func(f string) string { return f + "\n## Impact\n\nSecond.\n" },
		func(f string) string { return strings.Replace(f, "## Impact\n", "## Impact\n\nBob's.\n", 1) },
		inDescription("Later."))
	rec := e.do(t, "dora", "POST", fpath+"/s/Impact", url.Values{"body": {"mine"}, "base": {"0000000000000000"}}, nil)
	if b := rec.Body.String(); rec.Code != http.StatusConflict || !strings.Contains(b, "Changed by bob") {
		t.Errorf("conflict %d: %s", rec.Code, between(b, "Changed by", "<"))
	}
}

// A text only the merge wrote has nobody's name at a conflict. An editor
// opened on it has it as its base once it is changed again: the diff shows
// what each side removed.
func TestConflictOnTheTextOfAPushedMerge(t *testing.T) {
	e := setup(t)
	websiteEdit(t, e, "From the website.")
	pushMerge(t, e, inDescription("From the clone."), func(f string) string {
		return strings.Replace(f, "From the website.", "Only in the merge.", 1)
	})
	save := func(base string) string {
		t.Helper()
		rec := e.do(t, "bob", "POST", fpath+"/s/Impact", url.Values{"body": {"mine"}, "base": {base}}, nil)
		if rec.Code != http.StatusConflict {
			t.Fatalf("code %d", rec.Code)
		}
		return rec.Body.String()
	}
	if b := save("0000000000000000"); strings.Contains(b, "Changed by") {
		t.Errorf("a name for the merge's text: %s", between(b, "Changed by", "<"))
	}
	ref, err := e.srv.Store.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := ref.F.Section("Impact")
	websiteEdit(t, e, "After the merge.")
	if b := save(store.BodyHash(body)); !strings.Contains(b, "Changed by alice") || !hasLine(b, "del", "Only in the merge.") {
		t.Errorf("the merge's text is not the base:\n%s", between(b, `class="dhead"`, `</form>`))
	}
}
