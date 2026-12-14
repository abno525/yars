package export

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// loginServer is a self-hosted Confluence and Jira that keeps the login of
// every request and answers code to all of them (0: as the real ones do).
func loginServer(t *testing.T, code int) (base string, logins *[]string) {
	t.Helper()
	logins = &[]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*logins = append(*logins, r.Header.Get("Authorization"))
		switch {
		case code != 0:
			w.WriteHeader(code)
		case r.Method == "GET":
			io.WriteString(w, `{"issues":[]}`)
		default:
			io.WriteString(w, `{"id":"1","key":"PEN-1","version":{"number":1}}`)
		}
	}))
	t.Cleanup(srv.Close)
	return strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), logins
}

func loginExporters(base string) map[string]Exporter {
	return map[string]Exporter{
		"confluence": {ID: "c", Type: "confluence", Confluence: &ConfluenceConf{BaseURL: base, Space: "S", UserEnv: "CONFLUENCE_USER", TokenEnv: "CONFLUENCE_TOKEN"}},
		"jira":       {ID: "j", Type: "jira", Jira: &JiraConf{BaseURL: base, Project: "PEN", IssueType: "Bug", UserEnv: "JIRA_USER", TokenEnv: "JIRA_TOKEN"}},
	}
}

func serverKey(user, token string) func(string) string {
	return func(k string) string {
		return map[string]string{"CONFLUENCE_USER": user, "JIRA_USER": user, "CONFLUENCE_TOKEN": token, "JIRA_TOKEN": token}[k]
	}
}

// A self-hosted Confluence or Jira takes a user name with its password, or a
// personal access token, which is no password: it goes alone, as a bearer
// token. A key without a user name is such a token, the server's and a
// person's own.
func TestSelfHostedLogin(t *testing.T) {
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("bot:secret"))
	for _, c := range []struct {
		name   string
		getenv func(string) string
		creds  *Creds
		want   string
	}{
		{"server's password", serverKey("bot", "secret"), nil, basic},
		{"server's token", serverKey("", "secret"), nil, "Bearer secret"},
		{"server's token from a file", serverKey(" ", "secret\n"), nil, "Bearer secret"},
		{"own password", serverKey("", ""), &Creds{User: "bot", Token: "secret"}, basic},
		{"own token", serverKey("bot", "x"), &Creds{Token: "secret"}, "Bearer secret"},
	} {
		base, logins := loginServer(t, 0)
		for service, e := range loginExporters(base) {
			*logins = nil
			r, _ := runner(t, "")
			r.Getenv = c.getenv
			in := oneFinding(t)
			in.Creds = c.creds
			if _, err := r.Run(context.Background(), e, in); err != nil {
				t.Errorf("%s, %s: %v", service, c.name, err)
			}
			for _, got := range *logins {
				if got != c.want {
					t.Errorf("%s, %s: login %q, want %q", service, c.name, got, c.want)
				}
			}
			if len(*logins) == 0 {
				t.Errorf("%s, %s: nothing sent", service, c.name)
			}
		}
	}
}

// Without a token nothing is sent, and the refusal names the variables.
func TestNoLogin(t *testing.T) {
	base, logins := loginServer(t, 0)
	for service, e := range loginExporters(base) {
		r, _ := runner(t, "")
		r.Getenv = serverKey("bot", "")
		_, err := r.Run(context.Background(), e, oneFinding(t))
		if name := strings.ToUpper(service) + "_TOKEN"; err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", service, err)
		}
		in := oneFinding(t)
		in.Creds = &Creds{User: "bot"}
		if _, err := r.Run(context.Background(), e, in); err == nil || !strings.Contains(err.Error(), "personal key incomplete") {
			t.Errorf("%s, own key: %v", service, err)
		}
	}
	if len(*logins) != 0 {
		t.Fatalf("sent %v", *logins)
	}
}

// A login that is refused says how it was sent: a password sent as a token,
// or the other way round, reads the same at the service. So does a 403 to a
// token, which a service too old for tokens takes for no login at all.
func TestRefusedLoginSaysHow(t *testing.T) {
	for _, c := range []struct {
		code       int
		user, want string
	}{
		{401, "", "sent as a personal access token"},
		{401, "bot", "sent with a user name"},
		{403, "", "sent as a personal access token"},
	} {
		base, _ := loginServer(t, c.code)
		for service, e := range loginExporters(base) {
			r, _ := runner(t, "")
			r.Getenv = serverKey(c.user, "secret")
			_, err := r.Run(context.Background(), e, oneFinding(t))
			if err == nil || !strings.Contains(err.Error(), "HTTP "+strconv.Itoa(c.code)) || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "secret") {
				t.Errorf("%s, %d: %v, want %q", service, c.code, err, c.want)
			}
		}
	}
}

// After some failed logins a self-hosted service asks for a CAPTCHA and
// refuses the API's without a look at the password. It says so in a header:
// neither the key nor base_url is what to look at then.
func TestLoginHeldBackByCaptcha(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seraph-LoginReason", "AUTHENTICATION_DENIED")
		w.Header().Set("Content-Type", "text/html;charset=UTF-8")
		w.WriteHeader(403)
		io.WriteString(w, "<html><title>Forbidden (403)</title></html>")
	}))
	defer srv.Close()
	for service, e := range loginExporters(strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)) {
		r, _ := runner(t, "")
		r.Getenv = serverKey("bot", "secret")
		_, err := r.Run(context.Background(), e, oneFinding(t))
		if err == nil || !strings.Contains(err.Error(), "HTTP 403") || !strings.Contains(err.Error(), "CAPTCHA") || strings.Contains(err.Error(), "base_url") {
			t.Errorf("%s: %v", service, err)
		}
	}
}
