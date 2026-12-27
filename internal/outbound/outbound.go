// Package outbound has the HTTP client YARS sends with to a destination an
// admin configured (Confluence, Jira, a webhook): requests that carry a key,
// a signature and finding text. Such a request goes to the configured
// address only: a redirect to another host, another port or from https to
// http is refused, so neither the credentials nor the body follow it.
package outbound

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Refused is the error of a redirect that is not followed: one that leaves the
// first request's address, or one that turns its Method into a GET. It names
// the host only: a query string may carry a token.
type Refused struct {
	Host   string
	Method string // "" for a redirect to another address
}

func (e *Refused) Error() string { return "redirect to " + e.Host + " refused" + e.why() }

// Short is the error without the host, for people who are not told the
// address.
func (e *Refused) Short() string { return "redirect refused" + e.why() }

func (e *Refused) why() string {
	if e.Method == "" {
		return ""
	}
	return ": it turns the " + e.Method + " into a GET"
}

// Client is an http.Client with the timeout that follows redirects only on
// the address the request was made for, and only as that request
// (SameAddress).
func Client(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: SameAddress}
}

// origin is a URL's scheme, host name and port, the scheme's own port
// filled in.
func origin(u *url.URL) string {
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return u.Scheme + "://" + strings.ToLower(u.Hostname()) + ":" + port
}

// SameAddress is a CheckRedirect: it follows a redirect (ten at most, as
// the standard client) only to the scheme, host and port of the first
// request, and answers a *Refused for any other. After 301, 302 and 303 the
// standard client sends a GET without a body in place of a write: that is
// refused too, or the answer to the GET would pass for the answer to the write.
func SameAddress(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if len(via) == 0 {
		return nil
	}
	if origin(req.URL) != origin(via[0].URL) {
		return &Refused{Host: req.URL.Host}
	}
	if req.Method != via[0].Method {
		return &Refused{Host: req.URL.Host, Method: via[0].Method}
	}
	return nil
}
