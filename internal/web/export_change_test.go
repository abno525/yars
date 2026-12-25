package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// atPost is an HTTP client that calls do once, before its nth POST goes out.
type atPost struct {
	n  *int
	do func()
}

func (c atPost) Do(r *http.Request) (*http.Response, error) {
	if r.Method == "POST" {
		if *c.n--; *c.n == 0 {
			c.do()
		}
	}
	return http.DefaultClient.Do(r)
}

// sendChanged is dora's send of F-001 and F-002 to Jira with change made before
// the nth issue goes out: what became of each, and the page of the result.
func sendChanged(t *testing.T, n int, change func(e *env, f2 string) error) (e *env, j *jiraStub, items []store.SentItem, page string) {
	t.Helper()
	e = setupSerial(t)
	e.toComplete(t)
	f2 := e.secondComplete(t)
	e.exporters(t, fakePandoc)
	j = e.jira(t, true)
	e.srv.Export.HTTP = atPost{&n, func() {
		if err := change(e, f2); err != nil {
			t.Errorf("the change: %v", err)
		}
	}}
	page = e.follow(t, "dora", e.do(t, "dora", "POST", "/e/acme/export", url.Values{"dest": {"jira"}, "finding": {fdir, f2}}, nil))
	h, err := e.srv.Store.DB().Exports("acme", 10)
	if err != nil || len(h) != 1 {
		t.Fatalf("history %+v %v", h, err)
	}
	if items = itemsOf(h[0]); len(items) != 2 {
		t.Fatalf("the findings of the send: %+v", items)
	}
	return e, j, items, page
}

// A finding corrected while the ones before it are sent goes out as it is then.
func TestSendReadsEachFindingAgain(t *testing.T) {
	e, j, items, _ := sendChanged(t, 1, func(e *env, f2 string) error {
		return e.srv.Store.UpdateSection("acme", f2, "Impact", "The corrected impact.", "", wDora)
	})
	if len(j.texts) != 2 || !strings.Contains(j.texts[1], "The corrected impact.") {
		t.Errorf("Jira got %q", j.texts)
	}
	if !items[0].Marked || !items[1].Marked || e.statusOf(t, "acme", items[1].Dir) != "reported" {
		t.Errorf("the findings of the send: %+v", items)
	}
}

// What changed while it was sent itself, its text or a file of it, is not marked
// reported, and the result says so. It arrived all the same.
func TestSendChangedIsNotMarked(t *testing.T) {
	const why = "not marked reported: the finding changed while it was sent"
	for what, change := range map[string]func(e *env, f2 string) error{
		"text": func(e *env, f2 string) error {
			return e.srv.Store.UpdateSection("acme", f2, "Impact", "The corrected impact.", "", wDora)
		},
		"file": func(e *env, f2 string) error {
			_, err := e.srv.Store.AddAttachment("acme", f2, "new.txt", []byte("more"), wDora)
			return err
		},
	} {
		t.Run(what, func(t *testing.T) {
			e, j, items, page := sendChanged(t, 2, change)
			if len(j.texts) != 2 || strings.Contains(j.texts[1], "corrected") {
				t.Errorf("Jira got %q", j.texts)
			}
			if !items[0].Marked || !items[1].OK || items[1].Marked || items[1].Error != why || items[1].Retryable() {
				t.Errorf("the findings of the send: %+v", items)
			}
			if st := e.statusOf(t, "acme", items[1].Dir); st != "complete" {
				t.Errorf("F-002 is %s", st)
			}
			if !strings.Contains(page, "sent · "+why) || !strings.Contains(page, "2 of 2 · 1 reported") {
				t.Errorf("the result:\n%s", between(page, `role="status"`, "</section>"))
			}
		})
	}
}

// A finding that may not leave any more when its turn comes is not sent: it was
// reopened, the engagement was archived, or the sender lost the role or the
// account. Each says why, and what was sent before stays sent.
func TestSendAsksAgainForEachFinding(t *testing.T) {
	for what, c := range map[string]struct {
		change func(e *env, f2 string) error
		why    string
	}{
		"reopened": {func(e *env, f2 string) error {
			return e.srv.Store.Transition("acme", f2, workflow.Reopen, "It is wrong.", wDora)
		}, "not sent: F-002 is verification"},
		"archived": {func(e *env, _ string) error { return e.srv.Store.Archive("acme", wDora) },
			"not sent: " + store.ErrArchived.Error()},
		"no director any more": {func(e *env, _ string) error {
			_, err := e.srv.Store.DB().Exec("UPDATE users SET role = 'pentester' WHERE username = 'dora'")
			if err != nil {
				return err
			}
			return e.srv.Store.DB().AddMembers("acme", "dora")
		}, "not sent: F-002: only the author, a director or a lead can send a finding"},
		"disabled": {func(e *env, _ string) error { // the last admin: not through SetDisabled
			_, err := e.srv.Store.DB().Exec("UPDATE users SET disabled = 1 WHERE username = 'dora'")
			return err
		},
			"not sent: your account no longer opens this engagement"},
	} {
		t.Run(what, func(t *testing.T) {
			e, j, items, _ := sendChanged(t, 1, c.change)
			if len(j.writes) != 1 || !items[0].OK {
				t.Errorf("Jira got %v; %+v", j.writes, items)
			}
			if items[1].OK || items[1].Marked || items[1].URL != "" || items[1].Error != c.why || !items[1].Retryable() {
				t.Errorf("F-002: %+v, want %q", items[1], c.why)
			}
			if st := e.statusOf(t, "acme", items[1].Dir); st == "reported" {
				t.Errorf("F-002 is %s", st)
			}
		})
	}
}

// A file that is made while a director corrects its finding has the older text:
// the finding is not marked.
func TestFileOfChangedFindingIsNotMarked(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, gatedPandoc)
	t.Cleanup(func() { e.openGate(t) })
	id := e.mcpStart(t, wDora, "docx", fdir)
	e.pandocStarted(t)
	if err := e.srv.Store.UpdateSection("acme", fdir, "Impact", "The corrected impact.", "", wDora); err != nil {
		t.Fatal(err)
	}
	e.openGate(t)
	j := e.mcpEnded(t, wDora, id)
	if j.State != jobReady || len(j.Sent) != 1 || !j.Sent[0].OK || j.Sent[0].Marked || j.Sent[0].Error == "" || e.status(t) != "complete" {
		t.Errorf("the job: %+v; F-001 is %s", j, e.status(t))
	}
}
