package export

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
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
// or the other way round, reads the same at the service.
func TestRefusedLoginSaysHow(t *testing.T) {
	base, _ := loginServer(t, 401)
	for service, e := range loginExporters(base) {
		for want, user := range map[string]string{"as a personal access token": "", "with a user name": "bot"} {
			r, _ := runner(t, "")
			r.Getenv = serverKey(user, "secret")
			_, err := r.Run(context.Background(), e, oneFinding(t))
			if err == nil || !strings.Contains(err.Error(), "HTTP 401") || !strings.Contains(err.Error(), "sent "+want) || strings.Contains(err.Error(), "secret") {
				t.Errorf("%s: %v, want %q", service, err, want)
			}
		}
	}
}
