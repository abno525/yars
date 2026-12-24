package export

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// Status is an issue's status: Jira's name of it and its category. A category
// is new, indeterminate or done for these keys, which are expected of Jira and
// were not confirmed in its documentation, unknown for every other key, and
// notfound (without a name) for an issue that Jira answers 404 for.
type Status struct{ Name, Category string }

const (
	StatusUnknown  = "unknown"
	StatusNotFound = "notfound"
)

// statusTime is how long the answer to a status may take: a send does not wait
// longer for this extra.
const statusTime = 15 * time.Second

// ErrNoStatus: Jira answered and the answer has no status that is understood.
var ErrNoStatus = errors.New("the answer has no status")

var issueKey = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*-[0-9]+$`)

// IsIssueKey reports whether the id of a remembered page or issue is a Jira
// issue key such as PEN-12. A Confluence page's is digits only.
func IsIssueKey(id string) bool { return issueKey.MatchString(id) }

// readStatus is the field status of an issue; the zero Status when it has no
// name or another form. Jira's documentation has no closed list of the
// category's keys, so an unknown one is no error and never counts as done.
func readStatus(raw json.RawMessage) Status {
	var s struct {
		Name           string
		StatusCategory json.RawMessage
	}
	if json.Unmarshal(raw, &s) != nil {
		return Status{}
	}
	name := statusName(s.Name)
	if name == "" {
		return Status{}
	}
	var cat struct{ Key string }
	json.Unmarshal(s.StatusCategory, &cat)
	switch cat.Key {
	case "new", "indeterminate", "done":
		return Status{name, cat.Key}
	}
	return Status{name, StatusUnknown}
}

// statusName is a name of Jira's on one line, of at most 100 characters and
// without control characters, those that turn the writing direction too.
func statusName(s string) string {
	s = strings.Join(strings.Fields(strings.ToValidUTF8(s, "")), " ")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, s)
	if rs := []rune(s); len(rs) > 100 {
		s = string(rs[:100])
	}
	return strings.TrimSpace(s)
}

// status reads the status of the issue key as l. base is Jira's API.
func (r *Runner) status(ctx context.Context, what string, l login, base, key string) (Status, error) {
	ctx, cancel := context.WithTimeout(ctx, min(statusTime, r.limit(false)))
	defer cancel()
	data, err := r.call(ctx, what, l, "GET", base+"/issue/"+url.PathEscape(key)+"?fields=status", nil)
	if err != nil {
		return Status{}, err
	}
	var got struct {
		Fields struct{ Status json.RawMessage }
	}
	if json.Unmarshal(data, &got) == nil {
		if s := readStatus(got.Fields.Status); s.Name != "" {
			return s, nil
		}
	}
	return Status{}, fmt.Errorf("%s failed: %w", what, ErrNoStatus)
}

// JiraStatus reads the status of one issue with the server's key. It takes no
// export worker, so it holds up nobody's export.
func (r *Runner) JiraStatus(ctx context.Context, e Exporter, key string) (Status, error) {
	j := e.Jira
	if err := validJira(j); err != nil {
		return Status{}, err
	}
	if err := httpsOnly(j.BaseURL, "jira"); err != nil {
		return Status{}, err
	}
	l, err := r.login(Input{}, "jira", j.BaseURL, j.UserEnv, j.TokenEnv)
	if err != nil {
		return Status{}, err
	}
	s, err := r.status(ctx, "jira "+key, l, strings.TrimRight(j.BaseURL, "/")+"/rest/api/2", key)
	if StatusCode(err) == http.StatusNotFound {
		return Status{Category: StatusNotFound}, nil
	}
	return s, err
}

// ServerKey reports whether the server has a key of its own for the Jira
// destination e.
func (r *Runner) ServerKey(e Exporter) bool {
	if e.Type != "jira" || e.Jira == nil || r.Getenv == nil {
		return false
	}
	_, err := r.login(Input{}, "jira", e.Jira.BaseURL, e.Jira.UserEnv, e.Jira.TokenEnv)
	return err == nil
}

// StatusCode is the HTTP status of a service's refusal, 0 for any other error.
// A web page with a code that says something of the page or issue asked for
// (200, 404) is another error: a proxy or a wrong address answered.
func StatusCode(err error) int {
	var se *statusError
	if !errors.As(err, &se) || se.html && (se.code/100 == 2 || se.code == http.StatusNotFound) {
		return 0
	}
	return se.code
}

// KeyRefused reports a refusal of the login itself: a 401, or a 403 that is a
// web page or names the login as its reason. Any other 403 can be about the one
// issue that was asked for.
func KeyRefused(err error) bool {
	var se *statusError
	return errors.As(err, &se) && (se.code == http.StatusUnauthorized || se.code == http.StatusForbidden && (se.html || se.denied))
}

// RetryAfter is how long the service asked to wait before the next request, at
// most a day; 0 when it did not say.
func RetryAfter(err error) time.Duration {
	var se *statusError
	if errors.As(err, &se) {
		return se.wait
	}
	return 0
}
