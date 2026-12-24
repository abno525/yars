package web

import (
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
)

// pushSteps puts one commit of who on eng's repository for each step, all in
// one push. A step gets the findings folder.
func pushSteps(t *testing.T, e *env, eng string, who config.User, steps ...func(findings string) error) {
	t.Helper()
	ed := filepath.Join(e.dir, "engagements", eng)
	e.srv.Store.ReceivePush(eng, who, func() {
		for i, step := range steps {
			if err := step(filepath.Join(ed, "findings")); err != nil {
				t.Error(err)
			}
			for _, args := range [][]string{{"add", "-A"}, {"commit", "-qm", "push " + strconv.Itoa(i+1)}} {
				c := exec.Command("git", append([]string{"-C", ed, "-c", "user.name=" + who.Username, "-c", "user.email=" + who.Username + "@acme.example", "-c", "commit.gpgsign=false"}, args...)...)
				if out, err := c.CombinedOutput(); err != nil {
					t.Errorf("git %v: %v\n%s", args, err, out)
				}
			}
		}
	})
}

// rowsOf are the rows of a history page, newest first: "<who> <what>".
func rowsOf(t *testing.T, e *env, user, url string) string {
	t.Helper()
	var rows []string
	for _, ev := range strings.Split(e.do(t, user, "GET", url, nil, nil).Body.String(), `<span class="evline">`)[1:] {
		rows = append(rows, between(ev, "<strong>", "</strong>")[len("<strong>"):]+" "+between(ev, `<span class="evact">`, "</span>")[len(`<span class="evact">`):])
	}
	return strings.Join(rows, ", ")
}

// A director deletes a finding by mistake and puts it back in the next commit
// of the same push. Who wrote the text is still the one who did, and the two
// commits have their subjects.
func TestHistoryOfAFindingPutBack(t *testing.T) {
	e := setup(t)
	websiteEdit(t, e, "From the website.")
	var b []byte
	md := func(findings string) string { return filepath.Join(findings, fdir, "finding.md") }
	pushSteps(t, e, "acme", wDora,
		func(d string) (err error) {
			if b, err = os.ReadFile(md(d)); err == nil {
				err = os.RemoveAll(filepath.Join(d, fdir))
			}
			return err
		},
		func(d string) error {
			os.MkdirAll(filepath.Join(d, fdir), 0o755)
			return os.WriteFile(md(d), b, 0o644)
		})
	rec := e.do(t, "bob", "POST", fpath+"/s/Impact", url.Values{"body": {"mine"}, "base": {"0000000000000000"}}, nil)
	if b := rec.Body.String(); rec.Code != http.StatusConflict || !strings.Contains(b, "Changed by alice") {
		t.Errorf("conflict %d: %s", rec.Code, between(b, "Changed by", "<"))
	}
	if got := rowsOf(t, e, "dora", fshort+"/history"); got != "dora push 2, dora push 1, alice edited Impact, alice created" {
		t.Errorf("rows %q", got)
	}
	// what the deletion took can't be restored from it
	ref, err := e.srv.Store.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	vs, err := e.srv.versions(ref)
	if err != nil || len(vs) != 4 {
		t.Fatalf("%d versions, %v", len(vs), err)
	}
	if d := diffOf(t, e, "dora", fshort+"/history?ev="+vs[1].Hash); !strings.Contains(d, "From the website.") || strings.Contains(d, "/history/restore") {
		t.Errorf("the deletion:\n%s", d)
	}
}

// A retest's finding gets another folder name in two commits, one that
// deletes it and one that adds it. Its first version is still what was copied
// from the original, and not the text as it was edited since.
func TestCopiedOriginalAfterASplitRename(t *testing.T) {
	e := setup(t)
	websiteEdit(t, e, "The original.")
	e.retestOfTest(t, "rt")
	if err := e.srv.Store.UpdateSection("rt", fdir, "Impact", "Retested.", "", wAlice); err != nil {
		t.Fatal(err)
	}
	const dir = "F-001-renamed"
	var b []byte
	pushSteps(t, e, "rt", wDora,
		func(d string) (err error) {
			if b, err = os.ReadFile(filepath.Join(d, fdir, "finding.md")); err == nil {
				err = os.RemoveAll(filepath.Join(d, fdir))
			}
			return err
		},
		func(d string) error {
			os.MkdirAll(filepath.Join(d, dir), 0o755)
			return os.WriteFile(filepath.Join(d, dir, "finding.md"), b, 0o644)
		})
	ref, err := e.srv.Store.Finding("rt", dir)
	if err != nil {
		t.Fatal(err)
	}
	f := e.srv.copiedOriginal(ref)
	if f == nil {
		t.Fatal("no first version")
	}
	if s, _ := f.Section("Impact"); strings.TrimSpace(s) != "The original." {
		t.Errorf("the original's Impact is %q", s)
	}
}

// A push gives the original another folder name: the retest's page still shows
// it with its status and Open, for who is on its team.
func TestRetestOfARenamedOriginal(t *testing.T) {
	e := setup(t)
	e.retestOfTest(t, "rt")
	pushSteps(t, e, "acme", wDora, func(d string) error {
		return os.Rename(filepath.Join(d, fdir), filepath.Join(d, "F-001-renamed"))
	})
	b := e.do(t, "dora", "GET", "/e/rt/f/001", nil, nil).Body.String()
	wantAll(t, "the original", between(b, `<section class="panel compact orig">`, "</section>"), `<span class="tag status-`, `href="/e/acme/f/001">Open</a>`)
}

// Alice makes a finding in her clone and drops it again before she pushes.
// The website gives the number, and with the same title the folder, to bob's:
// its history is bob's alone.
func TestHistoryOfAFindingInADroppedOnesFolder(t *testing.T) {
	e := setup(t)
	const dir = "F-002-xss"
	pushSteps(t, e, "acme", wAlice,
		func(d string) error {
			os.MkdirAll(filepath.Join(d, dir), 0o755)
			return os.WriteFile(filepath.Join(d, dir, "finding.md"), []byte("---\nid: F-002\ntitle: XSS\nauthor: alice\n---\n\n## Description\n\nDropped.\n"), 0o644)
		},
		func(d string) error { return os.RemoveAll(filepath.Join(d, dir)) })
	ref, err := e.srv.Store.CreateFinding("acme", "XSS", e.authorOf(wBob))
	if err != nil || ref.Dir != dir {
		t.Fatalf("%s, %v", ref.Dir, err)
	}
	if err := e.srv.Store.UpdateSection("acme", dir, "Impact", "Bob's.", "", wBob); err != nil {
		t.Fatal(err)
	}
	if got := rowsOf(t, e, "bob", "/e/acme/f/002/history"); got != "bob edited Impact, bob created" {
		t.Errorf("rows %q", got)
	}
}
