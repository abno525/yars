package export

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A send reads the status of the issue it wrote: with the list of its files
// when that is read, alone otherwise.
func TestJiraStatusAtSend(t *testing.T) {
	s := newJiraSend(t)
	s.j.status = map[string][2]string{"PEN-1": {"In Progress", "indeterminate"}}
	want := Status{"In Progress", "indeterminate"}
	check := func(what, fields string) {
		t.Helper()
		s.j.asked = nil
		res, _, err := s.run()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if res.Items[0].Status != want || !slices.Equal(s.j.asked, []string{fields}) {
			t.Errorf("%s: %+v, asked %v", what, res.Items[0].Status, s.j.asked)
		}
	}
	check("a new issue with files", "status,attachment")
	check("the same again", "status,attachment")
	s.text, s.mem.rows = "No file.", nil
	check("no file and none sent before", "status")
	s.e.Jira.Attachments = false
	check("without files", "status")
	// a status in no known form holds up no file and no send
	s = newJiraSend(t)
	s.j.list = `{"fields":{"status":"open","attachment":[]}}`
	if res := s.ok("a status in another form", jList+", "+jUpload+", "+jUpload); res.Items[0].Status != (Status{}) {
		t.Errorf("status %+v", res.Items[0].Status)
	}
	// files that fail leave the status that was read
	s = newJiraSend(t)
	s.j.status, s.j.failUpload = map[string][2]string{"PEN-1": {"In Progress", "indeterminate"}}, "F-001-log.txt"
	if res, _ := s.fails("an upload refused", "HTTP 403"); len(res.Items) != 1 || res.Items[0].Status != want {
		t.Errorf("after a refused upload: %+v", res.Items)
	}
}

// The status is an extra: a send without files whose status is not read is a
// send all the same, and the next findings of the run are not held up by it.
func TestJiraSendStatusFailureIgnored(t *testing.T) {
	r, e, j, _ := jiraSetup(t)
	j.statusCode = 500
	res, err := r.Run(context.Background(), e, input(t))
	if err != nil || len(res.Items) != 3 {
		t.Fatalf("%+v %v", res.Items, err)
	}
	for _, it := range res.Items {
		if it.Status != (Status{}) || it.Remote.ID == "" {
			t.Errorf("%+v", it)
		}
	}
	if len(j.asked) != 1 {
		t.Errorf("asked %v: a Jira that does not answer is asked again", j.asked)
	}
	// who sends the findings in runs of their own hears of it, and says so to
	// the next run
	if !res.StatusFailed {
		t.Error("the result does not say that the status was not read")
	}
	j.statusCode, j.asked = 0, nil
	in := input(t)
	in.SkipStatus = true
	if res, err := r.Run(context.Background(), e, in); err != nil || len(res.Items) != 3 || res.StatusFailed || len(j.asked) != 0 {
		t.Errorf("without the status: %+v %v, asked %v", res, err, j.asked)
	}
	if res, err := r.Run(context.Background(), e, input(t)); err != nil || res.StatusFailed || len(j.asked) != 3 {
		t.Errorf("with it: %+v %v, asked %v", res, err, j.asked)
	}
}

// The caller hears of an issue as soon as it is there: before its files and its
// status, which can take long or never end.
func TestJiraSentBeforeTheRest(t *testing.T) {
	for _, files := range []bool{true, false} {
		s := newJiraSend(t)
		s.e.Jira.Attachments = files
		s.j.status = map[string][2]string{"PEN-1": {"To Do", "new"}}
		for _, action := range []string{"created", "updated"} {
			in := s.input()
			var sent []Item
			s.j.asked = nil
			in.Sent = func(it Item) {
				if len(s.j.asked) != 0 {
					t.Errorf("files %v, %s: asked %v before", files, action, s.j.asked)
				}
				sent = append(sent, it)
			}
			if _, err := s.r.Run(context.Background(), s.e, in); err != nil {
				t.Fatal(err)
			}
			if len(sent) != 1 || sent[0].ID != "F-001" || sent[0].Remote.ID != "PEN-1" || sent[0].Action != action || !strings.HasSuffix(sent[0].URL, "/browse/PEN-1") || len(s.j.asked) != 1 {
				t.Errorf("files %v, %s: %+v, asked %v", files, action, sent, s.j.asked)
			}
		}
	}
}

// statusRunner is a runner and a destination at a Jira with this answer.
func statusRunner(t *testing.T, h http.HandlerFunc) (*Runner, Exporter) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	r, _ := runner(t, "")
	r.Getenv = serverKey("bot", "srvkey")
	return r, Exporter{ID: "j", Type: "jira", Jira: &JiraConf{BaseURL: srv.URL + "/", Project: "PEN", IssueType: "Bug", UserEnv: "JIRA_USER", TokenEnv: "JIRA_TOKEN"}}
}

func TestJiraStatusRead(t *testing.T) {
	long := strings.Repeat("a", 150)
	for _, c := range []struct {
		what, body string
		code       int
		want       Status
		status     int // StatusCode of the error; -1: no error
	}{
		{"open", `{"fields":{"status":{"name":"To Do","statusCategory":{"key":"new"}}}}`, 200, Status{"To Do", "new"}, -1},
		{"in progress", `{"fields":{"status":{"name":"Bei Prüfung","statusCategory":{"id":4,"key":"indeterminate"}}}}`, 200, Status{"Bei Prüfung", "indeterminate"}, -1},
		{"done", `{"fields":{"status":{"name":"Won't Do","statusCategory":{"key":"done"}}}}`, 200, Status{"Won't Do", "done"}, -1},
		// a category that is not known is none of the others, above all not done
		{"undefined", `{"fields":{"status":{"name":"Done","statusCategory":{"key":"undefined"}}}}`, 200, Status{"Done", "unknown"}, -1},
		{"ours", `{"fields":{"status":{"name":"X","statusCategory":{"key":"notfound"}}}}`, 200, Status{"X", "unknown"}, -1},
		{"another case", `{"fields":{"status":{"name":"X","statusCategory":{"key":"Done"}}}}`, 200, Status{"X", "unknown"}, -1},
		{"no category", `{"fields":{"status":{"name":"X"}}}`, 200, Status{"X", "unknown"}, -1},
		{"a category in another form", `{"fields":{"status":{"name":"X","statusCategory":["done"]}}}`, 200, Status{"X", "unknown"}, -1},
		{"a key in another form", `{"fields":{"status":{"name":"X","statusCategory":{"key":3}}}}`, 200, Status{"X", "unknown"}, -1},
		{"a long name", `{"fields":{"status":{"name":" In\r\n\u0000pro\u202egress ` + long + long + `","statusCategory":{"key":"new"}}}}`, 200, Status{"In progress " + long[:88], "new"}, -1},
		{"gone", `{"errorMessages":["Issue Does Not Exist"]}`, 404, Status{Category: "notfound"}, -1},
		{"no name", `{"fields":{"status":{"name":" \n ","statusCategory":{"key":"done"}}}}`, 200, Status{}, 0},
		{"no status", `{"fields":{}}`, 200, Status{}, 0},
		{"no JSON", `ok`, 200, Status{}, 0},
		{"refused", `{}`, 401, Status{}, 401},
		{"forbidden", `{}`, 403, Status{}, 403},
		{"too many", `{}`, 429, Status{}, 429},
		{"down", `down`, 503, Status{}, 503},
	} {
		r, e := statusRunner(t, func(w http.ResponseWriter, r *http.Request) {
			u, p, _ := r.BasicAuth()
			if r.Method != "GET" || r.URL.Path != "/rest/api/2/issue/PEN-1" || r.URL.RawQuery != "fields=status" || u != "bot" || p != "srvkey" {
				t.Errorf("%s: %s %s as %s", c.what, r.Method, r.URL, u)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(c.code)
			io.WriteString(w, c.body)
		})
		got, err := r.JiraStatus(context.Background(), e, "PEN-1")
		if got != c.want || (err == nil) != (c.status < 0) || err != nil && StatusCode(err) != c.status {
			t.Errorf("%s: %+v %v, want %+v", c.what, got, err, c.want)
		}
		if noStatus := c.status == 0; errors.Is(err, ErrNoStatus) != noStatus {
			t.Errorf("%s: %v is ErrNoStatus: %v", c.what, err, !noStatus)
		}
		if err != nil && (strings.Contains(err.Error(), "srvkey") || strings.Contains(err.Error(), "ok")) {
			t.Errorf("%s: %v has the key or the answer", c.what, err)
		}
	}
}

// A web page is not the API's answer, whatever its code: no issue is "not
// found" because a proxy or a wrong address said 404.
func TestJiraStatusWebPage(t *testing.T) {
	for _, code := range []int{200, 404} {
		r, e := statusRunner(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(code)
			io.WriteString(w, "<h1>Sign in</h1>")
		})
		if got, err := r.JiraStatus(context.Background(), e, "PEN-1"); err == nil || got != (Status{}) || StatusCode(err) != 0 || errors.Is(err, ErrNoStatus) {
			t.Errorf("%d: %+v %v", code, got, err)
		}
	}
}

// The server's own key alone reads a status, over https alone, and no longer
// than the runner's limit.
func TestJiraStatusKey(t *testing.T) {
	var asked atomic.Int32
	r, e := statusRunner(t, func(w http.ResponseWriter, req *http.Request) {
		asked.Add(1)
		<-req.Context().Done()
	})
	r.Timeout = 200 * time.Millisecond
	if _, err := r.JiraStatus(context.Background(), e, "PEN-1"); err == nil || StatusCode(err) != 0 || asked.Load() != 1 {
		t.Errorf("no answer: %v, asked %d", err, asked.Load())
	}
	if !r.ServerKey(e) {
		t.Error("the key is set")
	}
	r.Getenv = serverKey("bot", "")
	if _, err := r.JiraStatus(context.Background(), e, "PEN-1"); err == nil || asked.Load() != 1 || r.ServerKey(e) {
		t.Errorf("without a key: %v, asked %d", err, asked.Load())
	}
	r.Getenv = nil
	if r.ServerKey(e) || r.ServerKey(Exporter{Type: "pandoc"}) {
		t.Error("no environment, or no Jira")
	}
	r.Getenv = serverKey("bot", "srvkey")
	e.Jira.BaseURL = "http://jira.example"
	if _, err := r.JiraStatus(context.Background(), e, "PEN-1"); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("plain http: %v", err)
	}
}

// An answer that begins and does not end is a Jira that does not answer, not one
// without a status: who asked asks it no more.
func TestJiraStatusAnswerBreaksOff(t *testing.T) {
	for what, h := range map[string]http.HandlerFunc{
		"stalled": func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, `{"fields":`)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		},
		"cut": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100")
			io.WriteString(w, `{"fields":`)
		},
	} {
		r, e := statusRunner(t, h)
		r.Timeout = 200 * time.Millisecond
		_, err := r.JiraStatus(context.Background(), e, "PEN-1")
		if err == nil || errors.Is(err, ErrNoStatus) || StatusCode(err) != 0 || !strings.Contains(err.Error(), "jira PEN-1 failed: the answer broke off: ") {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestRetryAfter(t *testing.T) {
	for _, c := range []struct {
		header   string
		min, max time.Duration
	}{
		{"", 0, 0}, {"120", 2 * time.Minute, 2 * time.Minute}, {"-5", 0, 0}, {"soon", 0, 0}, {"99999999999999999999", 0, 0},
		{"9999999999999", 24 * time.Hour, 24 * time.Hour},
		{time.Now().Add(time.Hour).UTC().Format(http.TimeFormat), 59 * time.Minute, time.Hour},
		{time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat), 0, 0},
	} {
		r, e := statusRunner(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", c.header)
			w.WriteHeader(429)
		})
		_, err := r.JiraStatus(context.Background(), e, "PEN-1")
		if d := RetryAfter(err); d < c.min || d > c.max {
			t.Errorf("%q: %v", c.header, d)
		}
	}
	if RetryAfter(nil) != 0 || RetryAfter(errors.New("x")) != 0 || StatusCode(nil) != 0 {
		t.Error("an error without an answer")
	}
}

func TestIsIssueKey(t *testing.T) {
	for id, want := range map[string]bool{"PEN-12": true, "ab_C-3": true, "A1-9": true, "12345": false, "PEN-": false, "-1": false, "": false,
		"PEN-1/x": false, "PEN-1\n": false, "1A-2": false, "PEN 1-2": false} {
		if IsIssueKey(id) != want {
			t.Errorf("%q: %v", id, !want)
		}
	}
}
