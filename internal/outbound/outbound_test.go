package outbound

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// A redirect on the same address is followed when the request arrives behind
// it as it was sent. 301, 302 and 303 turn a write into a GET without its body:
// that is an error, not the answer to the write.
func TestRedirectKeepsTheRequest(t *testing.T) {
	for _, method := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"} {
		for _, code := range []int{301, 302, 303, 307, 308} {
			var got []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/a" {
					http.Redirect(w, r, "/b?token=x", code)
					return
				}
				b, _ := io.ReadAll(r.Body)
				got = append(got, r.Method+" "+string(b))
			}))
			body, read := "the text", method == "GET" || method == "HEAD"
			if read {
				body = ""
			}
			req, _ := http.NewRequest(method, srv.URL+"/a", strings.NewReader(body))
			resp, err := Client(5 * time.Second).Do(req)
			if err == nil {
				resp.Body.Close()
			}
			srv.Close()
			if read || code > 303 {
				if err != nil || !slices.Equal(got, []string{method + " " + body}) {
					t.Errorf("%s %d: %v, behind the redirect arrived %q", method, code, err, got)
				}
				continue
			}
			want := "redirect to " + req.URL.Host + " refused: it turns the " + method + " into a GET"
			var r *Refused
			if !errors.As(err, &r) || r.Error() != want || len(got) != 0 {
				t.Errorf("%s %d: %v, behind the redirect arrived %q", method, code, err, got)
			}
		}
	}
}

// A redirect is followed only on the first request's scheme, host and port.
func TestSameAddress(t *testing.T) {
	for _, c := range []struct {
		first, next string
		ok          bool
	}{
		{"https://firm.atlassian.net/rest/api", "https://firm.atlassian.net/rest/api/", true},
		{"https://firm.atlassian.net/a", "https://FIRM.atlassian.net:443/b?x=1", true},
		{"http://yars.local/a", "http://yars.local:80/b", true},
		{"https://firm.atlassian.net/a", "https://evil.example/a", false},
		{"https://firm.atlassian.net/a", "https://sub.firm.atlassian.net/a", false}, // the standard client keeps the key here
		{"https://firm.atlassian.net/a", "https://firm.atlassian.net:8443/a", false},
		{"https://firm.atlassian.net/a", "http://firm.atlassian.net/a", false},
		{"http://127.0.0.1:8080/a", "http://127.0.0.1:9090/a", false},
	} {
		first, _ := http.NewRequest("POST", c.first, nil)
		next, _ := http.NewRequest("POST", c.next, nil)
		err := SameAddress(next, []*http.Request{first})
		var r *Refused
		if (err == nil) != c.ok || (err != nil && (!errors.As(err, &r) || r.Host != next.URL.Host || r.Error() != "redirect to "+next.URL.Host+" refused")) {
			t.Errorf("%s -> %s: %v", c.first, c.next, err)
		}
	}
	// a chain is held to the first address, and ends after ten
	first, _ := http.NewRequest("GET", "https://a.example/1", nil)
	mid, _ := http.NewRequest("GET", "https://a.example/2", nil)
	back, _ := http.NewRequest("GET", "https://b.example/3", nil)
	if err := SameAddress(back, []*http.Request{first, mid}); err == nil {
		t.Error("the second hop left the first address")
	}
	via := make([]*http.Request, 10)
	for i := range via {
		via[i] = first
	}
	if err := SameAddress(mid, via); err == nil {
		t.Error("an eleventh redirect was followed")
	}
	if c := Client(0); c.CheckRedirect == nil {
		t.Error("Client follows every redirect")
	}
}
