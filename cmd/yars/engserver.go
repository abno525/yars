package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/abno525/yars/internal/gitserve"
	"github.com/abno525/yars/internal/store"
)

// engServer is the server of an engagement clone, with the login git saved.
type engServer struct {
	client     *http.Client // git's own settings for the server
	base, host string       // http[s]://<host>/git/e/<id>, and <host>
	user, pass string
	// origin is the clone's own URL (it may carry the login), dir the clone
	origin, dir string
}

// errNoOrigin: the clone is not one of /git/e/<id>.
var errNoOrigin = errors.New("this clone's origin is not a YARS engagement (/git/e/<id>)")

// notAsked says that a server gave no answer, and why.
type notAsked struct{ host, reason string }

func (e *notAsked) Error() string { return "could not ask " + e.host + ": " + e.reason }

// askContext is the context of asking a server for at most d; its cause says
// so once the time is up.
func askContext(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeoutCause(context.Background(), d, fmt.Errorf("no answer within %s", d))
}

// engURL turns an origin URL (http[s]://host[:port]/git/e/<id>[.git]) into
// the engagement's address on its server (without the login a URL may carry)
// and its ID; ok is false for any other URL.
func engURL(origin string) (base, eng string, ok bool) {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", "", false
	}
	id, ok := strings.CutPrefix(strings.TrimSuffix(strings.TrimSuffix(u.Path, "/"), ".git"), "/git/e/")
	if !ok || id == "" || strings.Contains(id, "/") {
		return "", "", false
	}
	out := url.URL{Scheme: u.Scheme, Host: u.Host, Path: "/git/e/" + id}
	return out.String(), id, true
}

// engLoginOf is engServerOf without the HTTP client: it asks git only.
func engLoginOf(ctx context.Context, dir string) (*engServer, error) {
	out, _ := gitCmd(ctx, dir, "config", "--get", "remote.origin.url").Output()
	s := &engServer{origin: strings.TrimSpace(string(out)), dir: dir}
	var ok bool
	if s.base, _, ok = engURL(s.origin); !ok {
		return nil, errNoOrigin
	}
	s.host = strings.TrimPrefix(strings.TrimPrefix(s.base, "http://"), "https://")
	s.host, _, _ = strings.Cut(s.host, "/")
	var err error
	s.user, s.pass, err = gitCredential(ctx, dir, s.origin)
	if ctx.Err() != nil {
		return nil, &notAsked{s.host, context.Cause(ctx).Error()}
	}
	if err != nil {
		return nil, fmt.Errorf("%w for %s; save one for git (a credential helper, then git fetch once; or a Git token in the clone URL)", errNoLogin, s.host)
	}
	return s, nil
}

// engServerOf is the server of the engagement clone at dir. Its error is
// errNoOrigin, errNoLogin (in words for the person) or a *notAsked: what a
// command prints, before what it did not do for it.
func engServerOf(ctx context.Context, dir string) (*engServer, error) {
	s, err := engLoginOf(ctx, dir)
	if err != nil {
		return nil, err
	}
	if s.client, err = gitHTTPClient(ctx, dir, s.origin); err != nil {
		return nil, &notAsked{s.host, err.Error()}
	}
	return s, nil
}

// refusal is the server's answer to a request it did not carry out, in its
// own words.
type refusal string

func (r refusal) Error() string { return string(r) }

// errBadAnswer: the server answered, but not what was asked for.
var errBadAnswer = errors.New("gave an answer yars cannot read")

// unsure is an error after the request went out: the server may have reserved
// the numbers all the same.
type unsure struct{ error }

func (e unsure) Unwrap() error { return e.error }

// maxReserveAnswer caps the answer that is read.
const maxReserveAnswer = 64 << 10

// reservedNumbers is the server's answer to a request for finding numbers.
type reservedNumbers struct {
	IDs      []string `json:"ids"`
	Author   string   `json:"author"`
	Sections []string `json:"sections"`
}

// reserve reserves the next n finding numbers of the engagement. The error is
// a refusal, a *notAsked, or errBadAnswer with the host; the last two are
// unsure when numbers may be reserved.
func (s *engServer) reserve(ctx context.Context, n int) (reservedNumbers, error) {
	var got reservedNumbers
	var sent atomic.Bool // set by the transport, which can outlive Do
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteHeaders: func() { sent.Store(true) }})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.base+"/reserve?count="+strconv.Itoa(n), nil)
	if err != nil {
		return got, &notAsked{s.host, err.Error()}
	}
	req.SetBasicAuth(s.user, s.pass)
	resp, err := s.client.Do(req)
	if err != nil {
		na := &notAsked{s.host, requestReason(ctx, err)}
		if sent.Load() {
			return got, unsure{na}
		}
		return got, na
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReserveAnswer+1))
	if err != nil {
		return got, unsure{&notAsked{s.host, requestReason(ctx, err)}}
	}
	switch resp.StatusCode {
	case http.StatusOK:
		if len(body) > maxReserveAnswer || json.Unmarshal(body, &got) != nil || !got.valid(n) {
			return reservedNumbers{}, unsure{fmt.Errorf("%s %w", s.host, errBadAnswer)}
		}
		return got, nil
	case http.StatusUnauthorized:
		s.forgetLogin(ctx)
		return got, &notAsked{s.host, "login refused"}
	case http.StatusForbidden, http.StatusConflict, http.StatusUnprocessableEntity:
		return got, refusalOf(resp.Status, body)
	case http.StatusNotFound:
		if strings.TrimSpace(string(body)) == gitserve.NoEngagement {
			return got, refusal(gitserve.NoEngagement)
		}
		// a server of 1.0 hands the path to git, which does not know it
		return got, &notAsked{s.host, "this server cannot reserve numbers"}
	}
	na := &notAsked{s.host, printable(statusReason(resp.Status, body))}
	if resp.StatusCode >= 500 { // a proxy's 504 says nothing of the server behind it
		return got, unsure{na}
	}
	return got, na
}

// refusalOf is the refusal in body: its JSON error, else its first line, else
// the status.
func refusalOf(status string, body []byte) refusal {
	var e struct {
		Error string `json:"error"`
	}
	text := string(body)
	if json.Unmarshal(body, &e) == nil {
		text = e.Error
	}
	if text = printable(text); text == "" {
		text = printable(status)
	}
	return refusal(text)
}

// printable is the first line of a server's text for the terminal: without
// control characters, and not longer than the longest refusal.
func printable(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 1000 {
		s = string(r[:1000]) + "…"
	}
	return s
}

// valid reports whether the answer can make n files: the numbers become
// folder names, the author and the sections text of the files. The names of
// the sections are the server's to choose (its config.yaml can be edited by
// hand): each need only be one line.
func (a reservedNumbers) valid(n int) bool {
	seen := map[int]bool{}
	for _, id := range a.IDs {
		num, ok := plainNum(id)
		if !ok || seen[num] {
			return false
		}
		seen[num] = true
	}
	for _, name := range a.Sections {
		if strings.ContainsFunc(name, func(r rune) bool { return unicode.IsControl(r) && r != '\t' }) {
			return false
		}
	}
	return len(a.IDs) == n && store.ValidID(a.Author) && len(a.Sections) != 0
}

// plainNum is the number of a finding ID that is "F-" and digits, nothing
// else; false for any other text.
func plainNum(id string) (int, bool) {
	digits, ok := strings.CutPrefix(id, "F-")
	if !ok || digits == "" || len(digits) > 18 || strings.Trim(digits, "0123456789") != "" {
		return 0, false
	}
	n, ok := store.FolderNum(id)
	return n, ok && n > 0
}

// forgetLogin has git's helper forget a login the server refused, as git
// does after a 401. One in the clone's URL stays.
func (s *engServer) forgetLogin(ctx context.Context) {
	if !loginInURL(s.origin) {
		rejectCredential(ctx, s.dir, s.origin, s.user, s.pass)
	}
}
