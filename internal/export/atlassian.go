package export

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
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

// quote is text of the service's answer as an error may have it: cut, and
// without the credentials.
func (l login) quote(s string) string {
	for _, secret := range []string{l.token, l.user} {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "***")
		}
	}
	if len(s) > 300 {
		s = strings.ToValidUTF8(s[:300], "") + "…"
	}
	return s
}

// unread says why an answer is not understood. The error of encoding/json can
// have a value of the answer in it, of any length: it is left out.
func unread(err error) string {
	var syntax *json.SyntaxError
	if errors.As(err, &syntax) {
		return "can't be read: " + syntax.Error()
	}
	return "can't be read: it has another form"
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
	// read from a file, a variable may end in a line break, which no header takes
	l := login{strings.TrimSpace(r.Getenv(userEnv)), strings.TrimSpace(r.Getenv(tokenEnv))}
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

// sendFile uploads a file as l, in the form both services take, with fields (a
// name and a value each) after it, and reads the answer as call.
func (r *Runner) sendFile(ctx context.Context, what string, l login, method, url string, name, ct string, data []byte, fields ...[2]string) ([]byte, error) {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, _ := mw.CreatePart(textproto.MIMEHeader{
		"Content-Disposition": {`form-data; name="file"; filename="` + name + `"`},
		"Content-Type":        {ct},
	})
	part.Write(data)
	for _, f := range fields {
		mw.WriteField(f[0], f[1])
	}
	mw.Close()
	req, err := http.NewRequestWithContext(ctx, method, url, &body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-Atlassian-Token", "no-check") // uploads are refused without it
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
	// Confluence's answer to a write carries the page's whole text
	data, broke := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	// a 204 may be called text/html as well: without text it is no page
	html := strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") && len(data) > 0
	if resp.StatusCode/100 == 2 && !html {
		// a write is done all the same, and who needs its answer sees that it is cut
		if broke != nil && req.Method == "GET" {
			return nil, fmt.Errorf("%s failed: the answer broke off: %v", what, broke)
		}
		return data, nil
	}
	msg := l.quote(refusal(data))
	denied := strings.Contains(resp.Header.Get("X-Seraph-LoginReason"), "AUTHENTICATION_DENIED")
	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		wait := "try again later"
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
			wait = fmt.Sprintf("wait %d s", s)
		}
		msg += " (too many requests: " + wait + ")"
	case denied:
		msg += " (too many failed logins: the service asks this account for a CAPTCHA, and takes no key until someone has signed in as it in the browser)"
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden && (html || l.user == ""):
		msg += " (" + l.how() + ")"
	case resp.StatusCode == http.StatusGone && !Cloud(req.URL.Host):
		msg += " (this looks like Atlassian's Cloud: its base_url is https://<site>.atlassian.net)"
	case html:
		msg += " (a web page, not the API's answer: check base_url, and for a sign-in page in front of it)"
	}
	return nil, &statusError{code: resp.StatusCode, msg: strings.TrimSpace(fmt.Sprintf("%s failed: HTTP %d %s", what, resp.StatusCode, strings.TrimSpace(msg))),
		html: html, denied: denied, wait: retryAfter(resp.Header.Get("Retry-After"), time.Now())}
}

// retryAfter is the wait a header Retry-After asks for, at most a day: seconds,
// as Jira and Confluence write it, or a date, as a proxy may.
func retryAfter(v string, now time.Time) time.Duration {
	const most = 24 * time.Hour
	if s, err := strconv.ParseInt(v, 10, 64); err == nil {
		return time.Duration(min(max(s, 0), int64(most/time.Second))) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return min(max(t.Sub(now), 0), most)
	}
	return 0
}

// refusal is what an answer that is an error says, in the forms the two
// services have: a message, Jira's messages and errors by field, and the
// list of errors of Confluence Cloud's version 2.
func refusal(data []byte) string {
	var e struct {
		Message       string
		ErrorMessages []string
		Errors        json.RawMessage
	}
	json.Unmarshal(data, &e)
	parts := append([]string{e.Message}, e.ErrorMessages...)
	var byField map[string]string
	var list []struct{ Title, Detail string }
	if json.Unmarshal(e.Errors, &byField) == nil {
		for _, k := range slices.Sorted(maps.Keys(byField)) {
			parts = append(parts, k+": "+byField[k])
		}
	} else if json.Unmarshal(e.Errors, &list) == nil {
		for _, one := range list {
			parts = append(parts, one.Title, one.Detail)
		}
	}
	return strings.TrimSpace(strings.Join(slices.DeleteFunc(parts, func(s string) bool { return s == "" }), "; "))
}

// statusError is a service's answer outside 2xx, or a web page in place of
// one.
type statusError struct {
	code   int
	msg    string
	html   bool          // a web page
	denied bool          // no key is taken before a CAPTCHA
	wait   time.Duration // the answer's Retry-After
}

func (e *statusError) Error() string { return e.msg }

// statusOf is the HTTP status of a service's answer that is an error, 0 for
// any other error and for none.
func statusOf(err error) int {
	var se *statusError
	if errors.As(err, &se) {
		return se.code
	}
	return 0
}

// notFound reports a 404 answer: the page or issue is gone.
func notFound(err error) bool { return statusOf(err) == http.StatusNotFound }

// TooMany reports a 429 answer: the service asks for a pause, and every
// request sent before it is over is refused too.
func TooMany(err error) bool { return statusOf(err) == http.StatusTooManyRequests }
