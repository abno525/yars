package web

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
)

// beforeCall is an HTTP client that is told of each request before it goes out.
type beforeCall func(*http.Request)

func (f beforeCall) Do(r *http.Request) (*http.Response, error) {
	f(r)
	return http.DefaultClient.Do(r)
}

// Two people send one finding at the same time, on the website or over MCP: it
// becomes one issue, which the second send updates. The destination marks
// nothing: a finding that the first send marked reported before the second one
// reads it would not be sent again.
func TestTwoSendsAtOnceMakeOneIssue(t *testing.T) {
	for _, over := range []string{"the website", "MCP"} {
		t.Run(over, func(t *testing.T) {
			e := setupSerial(t)
			e.toComplete(t)
			e.exporters(t, fakePandoc)
			j := e.jira(t, false)
			var mu sync.Mutex
			searches, both := 0, make(chan struct{})
			e.srv.Export.HTTP = beforeCall(func(r *http.Request) {
				if !strings.Contains(r.URL.Path, "/search") {
					return
				}
				mu.Lock()
				if searches++; searches == 2 {
					close(both)
				}
				mu.Unlock()
				select { // Jira is slow: a second look has the time to come
				case <-both:
				case <-time.After(500 * time.Millisecond):
				}
			})
			var wg sync.WaitGroup
			press := func(user string) {
				defer wg.Done()
				if rec := e.do(t, user, "POST", "/e/acme/export", url.Values{"dest": {"jira"}, "finding": {fdir}}, nil); rec.Code != http.StatusSeeOther {
					t.Errorf("%s's send: %d", user, rec.Code)
				}
			}
			wg.Add(1)
			go press("alice")
			if over == "MCP" {
				e.mcpEnded(t, wDora, e.mcpStart(t, wDora, "jira", fdir))
			} else {
				wg.Add(1)
				go press("dora")
			}
			wg.Wait()
			j.mu.Lock()
			defer j.mu.Unlock()
			if want := []string{"POST", "PUT PEN-1"}; !slices.Equal(j.writes, want) {
				t.Errorf("Jira got %v, want %v", j.writes, want)
			}
			h, err := e.srv.Store.DB().Exports("acme", 10)
			if err != nil || len(h) != 2 {
				t.Fatalf("history %+v %v", h, err)
			}
			for _, x := range h {
				if it := itemsOf(x)[0]; !x.OK || !strings.HasSuffix(it.URL, "/browse/PEN-1") {
					t.Errorf("%s's send: %+v", x.By, it)
				}
			}
		})
	}
}

// A send waits for the finding another one is sending, not for that whole send,
// and the server's stop ends the wait.
func TestSendWaitsForItsFindingAlone(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	f2 := e.secondComplete(t)
	e.exporters(t, fakePandoc)
	j := e.jira(t, true)
	at, goOn, n := make(chan struct{}), make(chan struct{}), 2
	e.srv.Export.HTTP = atPost{&n, func() { close(at); <-goOn }} // dora's send stands at F-002
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		e.do(t, "dora", "POST", "/e/acme/export", url.Values{"dest": {"jira"}, "finding": {fdir, f2}}, nil)
	}()
	free := sync.OnceFunc(func() { close(goOn) })
	defer wg.Wait()
	defer free()
	select {
	case <-at:
	case <-time.After(20 * time.Second):
		t.Fatal("the first send did not reach F-002")
	}
	sent := func(u config.User, dir string) (state, why string, ok bool) {
		job := e.mcpEnded(t, u, e.mcpStart(t, u, "jira", dir))
		if len(job.Sent) != 1 {
			t.Fatalf("%s's send: %+v", u.Username, job)
		}
		return job.State, job.Sent[0].Error, job.Sent[0].OK
	}
	if state, why, ok := sent(wAlice, fdir); state != jobReady || !ok {
		t.Errorf("F-001 beside it: %s, %q", state, why)
	}
	id := e.mcpStart(t, wBob, "jira", f2)
	time.Sleep(200 * time.Millisecond) // time enough for a send that does not wait
	if job, _ := e.srv.MCPExports().Job(wBob, "acme", id); job.State != jobRunning {
		t.Errorf("F-002 while it is sent: %+v", job)
	}
	e.srv.StopWorkers()
	if job := e.mcpEnded(t, wBob, id); job.State != jobFailed {
		t.Errorf("F-002 after the stop: %+v", job)
	}
	if h, err := e.srv.Store.DB().Exports("acme", 1); err != nil || len(h) != 1 || h[0].By != "bob" || itemsOf(h[0])[0].Error != "not sent: the server stopped" {
		t.Errorf("the stopped send in the history: %+v %v", h, err)
	}
	free()
	wg.Wait()
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.n != 2 {
		t.Errorf("two findings became %d issues: %v", j.n, j.writes)
	}
}
