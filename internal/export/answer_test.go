package export

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// answering is a server that gives every request the same answer.
func answering(t *testing.T, code int, contentType, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(code)
		io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
}

// An answer that is not the API's says what to look at: a sign-in page in
// front of the service, an address that is not the API's, or Atlassian's
// Cloud behind an address of the firm's own.
func TestAnswerThatIsNotTheAPI(t *testing.T) {
	for _, c := range []struct {
		name  string
		code  int
		ct    string
		body  string
		wants []string
	}{
		{"a web page", 200, "text/html; charset=utf-8", "<!DOCTYPE html><title>Log in</title>", []string{"a web page", "base_url"}},
		{"a web page, refused", 404, "text/html", "<!DOCTYPE html><title>Not found</title>", []string{"HTTP 404", "a web page", "base_url"}},
		{"cloud at another address", 410, "application/json", `{"message":"gone"}`, []string{"HTTP 410", "atlassian.net"}},
	} {
		base := answering(t, c.code, c.ct, c.body)
		for service, e := range loginExporters(base) {
			r, _ := runner(t, "")
			r.Getenv = serverKey("bot", "secret")
			_, err := r.Run(context.Background(), e, oneFinding(t))
			if err == nil {
				t.Errorf("%s, %s: no error", service, c.name)
				continue
			}
			for _, want := range c.wants {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%s, %s: %v lacks %q", service, c.name, err, want)
				}
			}
			if strings.Contains(err.Error(), "DOCTYPE") {
				t.Errorf("%s, %s: the page is in the error: %v", service, c.name, err)
			}
		}
	}
}

// A service that has had too many requests says how long to wait, in seconds.
// Anything else in the header is not repeated.
func TestTooManyRequests(t *testing.T) {
	const later = "(too many requests: try again later)"
	for after, want := range map[string]string{"30": "(too many requests: wait 30 s)", "": later, "Thu, 24 Dec 2026 10:00:00 GMT": later, "-1": later} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", after)
			w.Header().Set("Content-Type", "text/html") // whatever its text is
			w.WriteHeader(429)
			io.WriteString(w, "<p>slow down</p>")
		}))
		for service, e := range loginExporters(strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)) {
			r, _ := runner(t, "")
			r.Getenv = serverKey("bot", "secret")
			_, err := r.Run(context.Background(), e, oneFinding(t))
			if !TooMany(err) || !strings.Contains(err.Error(), "HTTP 429") || !strings.HasSuffix(err.Error(), want) {
				t.Errorf("%s, Retry-After %q: %v", service, after, err)
			}
		}
		srv.Close()
	}
	if TooMany(nil) || TooMany(&statusError{code: 403, msg: "no"}) {
		t.Error("another answer counts as too many requests")
	}
}

// An answer of another form is named so, and no value of it is repeated.
func TestConfluenceAnswerOfAnotherForm(t *testing.T) {
	const value = "12345678901234567890"
	base := answering(t, 200, "application/json", `{"id":`+value+`}`)
	r, _ := runner(t, "")
	r.Getenv = serverKey("bot", "secret")
	_, err := r.Run(context.Background(), loginExporters(base)["confluence"], oneFinding(t))
	if err == nil || !strings.HasSuffix(err.Error(), "failed: the answer can't be read: it has another form") || strings.Contains(err.Error(), value) {
		t.Errorf("error %v", err)
	}
}

// Confluence's answer to a write carries the page's text. However long, it
// is read to its end: the page's ID may stand after the text.
func TestConfluenceLongAnswer(t *testing.T) {
	text := strings.Repeat("a", 3<<20)
	base := answering(t, 200, "application/json", `{"body":{"storage":{"value":"`+text+`"}},"id":"77","version":{"number":1},"_links":{"base":"https://w","webui":"/p/77"}}`)
	r, _ := runner(t, "")
	r.Getenv = serverKey("bot", "secret")
	res, err := r.Run(context.Background(), loginExporters(base)["confluence"], oneFinding(t))
	if err != nil {
		t.Fatal(err)
	}
	if it := res.Items[0]; it.Remote != (Remote{ID: "77", Version: 1}) || it.URL != "https://w/p/77" {
		t.Fatalf("item %+v", it)
	}
}
