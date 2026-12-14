package export

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// Cloud reports whether host (a destination's, with or without a port) is
// Atlassian's Cloud: a site (firm.atlassian.net), or the gateway an API token
// with scopes is used at (api.atlassian.com). Confluence and Jira on any
// other host are self-hosted (Data Center), with other addresses in their
// API and other logins.
func Cloud(host string) bool {
	host = strings.ToLower((&url.URL{Host: host}).Hostname())
	return strings.HasSuffix(host, ".atlassian.net") || host == "api.atlassian.com"
}

// cloudURL is Cloud for a destination's address.
func cloudURL(base string) bool {
	u, err := url.Parse(base)
	return err == nil && Cloud(u.Host)
}

// httpsOnly refuses a service address that isn't https (plain http only to
// this machine, for tests and tunnels).
func httpsOnly(base, service string) error {
	u, err := url.Parse(base)
	local := err == nil && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1")
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && local)) {
		return errors.New(service + " base_url must use https")
	}
	return nil
}

// login is who a request is sent as: a user name with its password or API
// token, or, without a user name, a personal access token of a self-hosted
// Confluence or Jira, which those take as a bearer token and not as a
// password.
type login struct{ user, token string }

func (l login) sign(req *http.Request) {
	if l.user == "" {
		req.Header.Set("Authorization", "Bearer "+l.token)
		return
	}
	req.SetBasicAuth(l.user, l.token)
}

// how says how the key went out, for the refusal of it.
func (l login) how() string {
	if l.user == "" {
		return "the key was sent as a personal access token"
	}
	return "the key was sent with a user name"
}

// login is the sender's own key when the input has one, otherwise the
// server's from the environment, for the service at base. Cloud takes no key
// without a user name.
func (r *Runner) login(in Input, service, base, userEnv, tokenEnv string) (login, error) {
	cloud := cloudURL(base)
	if in.Creds != nil {
		l := login{in.Creds.User, in.Creds.Token}
		if l.token == "" || l.user == "" && cloud {
			return login{}, errors.New(service + " personal key incomplete")
		}
		return l, nil
	}
	l := login{r.Getenv(userEnv), r.Getenv(tokenEnv)}
	switch {
	case cloud && (l.user == "" || l.token == ""):
		return login{}, fmt.Errorf("%s credentials missing: set %s and %s on the server", service, userEnv, tokenEnv)
	case l.token == "":
		return login{}, fmt.Errorf("%s credentials missing: set %s on the server, and %s unless it is a personal access token", service, tokenEnv, userEnv)
	}
	return l, nil
}

// call sends one JSON request as l. Error messages from the service never
// carry the credentials.
func (r *Runner) call(ctx context.Context, what string, l login, method, url string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return r.send(req, what, l)
}

// send sends req as l and reads the JSON answer, as call.
func (r *Runner) send(req *http.Request, what string, l login) ([]byte, error) {
	req.Header.Set("Accept", "application/json")
	l.sign(req)
	resp, err := r.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s failed: %v", what, errors.Unwrap(err))
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Message       string
			ErrorMessages []string
			Errors        map[string]string
		}
		json.Unmarshal(data, &e)
		parts := append([]string{e.Message}, e.ErrorMessages...)
		for k, v := range e.Errors {
			parts = append(parts, k+": "+v)
		}
		msg := strings.TrimSpace(strings.Join(slices.DeleteFunc(parts, func(s string) bool { return s == "" }), "; "))
		for _, secret := range []string{l.token, l.user} { // never echo credentials
			if secret != "" {
				msg = strings.ReplaceAll(msg, secret, "***")
			}
		}
		if len(msg) > 300 {
			msg = msg[:300] + "…"
		}
		if resp.StatusCode == http.StatusUnauthorized {
			msg = strings.TrimSpace(msg + " (" + l.how() + ")")
		}
		return nil, &statusError{resp.StatusCode, strings.TrimSpace(fmt.Sprintf("%s failed: HTTP %d %s", what, resp.StatusCode, msg))}
	}
	return data, nil
}

// statusError is a service's answer outside 2xx.
type statusError struct {
	code int
	msg  string
}

func (e *statusError) Error() string { return e.msg }

// notFound reports a 404 answer: the page or issue is gone.
func notFound(err error) bool {
	var se *statusError
	return errors.As(err, &se) && se.code == http.StatusNotFound
}
