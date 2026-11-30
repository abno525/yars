package notify

import (
	"cmp"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
)

// fakeSMTP is an SMTP server on 127.0.0.1 for one test: it offers STARTTLS
// or not, speaks TLS from the first byte or not, can stall at a step, and
// records the commands it got and the mail's text.
type fakeSMTP struct {
	startTLS, implicit bool
	auth               bool   // offers AUTH PLAIN and takes any login
	listen             string // the address to listen on ("": 127.0.0.1)
	stall              string // "greeting" or "data": no answer from there on
	conf               *tls.Config
	roots              *x509.CertPool
	port               int

	mu   sync.Mutex
	cmds []string
	data string
}

// newFakeSMTP starts f's listener; the server's certificate is httptest's,
// for 127.0.0.1, and roots trust it.
func newFakeSMTP(t *testing.T, f *fakeSMTP) *fakeSMTP {
	t.Helper()
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(ts.Close)
	f.conf = ts.TLS
	f.roots = x509.NewCertPool()
	f.roots.AddCert(ts.Certificate())
	ln, err := net.Listen("tcp", net.JoinHostPort(cmp.Or(f.listen, "127.0.0.1"), "0"))
	if err != nil && f.listen != "" {
		t.Skipf("no listener on %s here: %v", f.listen, err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f.port = ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeSMTP) record(cmd string) {
	f.mu.Lock()
	f.cmds = append(f.cmds, cmd)
	f.mu.Unlock()
}

// saw reports whether the server got a command that starts with verb.
func (f *fakeSMTP) saw(verb string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.cmds {
		if strings.HasPrefix(strings.ToUpper(c), verb) {
			return true
		}
	}
	return false
}

func (f *fakeSMTP) serve(c net.Conn) {
	defer c.Close()
	if f.implicit {
		c = tls.Server(c, f.conf)
	}
	if f.stall == "greeting" {
		io.Copy(io.Discard, c) // until the client gives up
		return
	}
	tp := textproto.NewConn(c)
	tp.PrintfLine("220 fake ESMTP")
	secure := f.implicit
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		f.record(line)
		verb, _, _ := strings.Cut(strings.ToUpper(line), " ")
		switch verb {
		case "EHLO", "HELO":
			tp.PrintfLine("250-fake")
			if f.auth {
				tp.PrintfLine("250-AUTH PLAIN")
			}
			if f.startTLS && !secure {
				tp.PrintfLine("250 STARTTLS")
			} else {
				tp.PrintfLine("250 8BITMIME")
			}
		case "AUTH":
			if !f.auth {
				tp.PrintfLine("502 no")
				continue
			}
			tp.PrintfLine("235 ok")
		case "STARTTLS":
			tp.PrintfLine("220 go ahead")
			tc := tls.Server(c, f.conf)
			if tc.Handshake() != nil {
				return
			}
			c, tp, secure = tc, textproto.NewConn(tc), true
		case "MAIL", "RCPT":
			tp.PrintfLine("250 ok")
		case "DATA":
			tp.PrintfLine("354 go ahead")
			if f.stall == "data" {
				io.Copy(io.Discard, c)
				return
			}
			lines, err := tp.ReadDotLines()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.data = strings.Join(lines, "\n")
			f.mu.Unlock()
			tp.PrintfLine("250 queued")
		case "QUIT":
			tp.PrintfLine("221 bye")
			return
		default:
			tp.PrintfLine("502 no")
		}
	}
}

// mailer is an SMTP mailer for f.
func (f *fakeSMTP) mailer() SMTP {
	return SMTP{Cfg: config.SMTPConfig{Host: "127.0.0.1", Port: f.port, From: "yars@acme.example"}, Roots: f.roots}
}

// sendWithin sends one mail through m, waiting for it with a generous
// deadline.
func sendWithin(t *testing.T, m SMTP) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- m.Send("pen1@client.example", "[YARS] Returned to me", "line") }()
	select {
	case err := <-done:
		return err
	case <-time.After(20 * time.Second):
		t.Fatal("the mail neither went nor failed")
		return nil
	}
}

// TLS is required: a server that offers no STARTTLS gets no mail, not even
// its envelope.
func TestSMTPRefusesPlain(t *testing.T) {
	f := newFakeSMTP(t, &fakeSMTP{})
	err := sendWithin(t, f.mailer())
	if err == nil || mailErr(err) != "TLS required" {
		t.Fatalf("err %v (%q)", err, mailErr(err))
	}
	for _, v := range []string{"MAIL", "RCPT", "DATA"} {
		if f.saw(v) {
			t.Fatalf("the server got %s in plain", v)
		}
	}
}

// STARTTLS with a trusted certificate: the mail goes after it, with its Date
// and Message-ID; an untrusted certificate sends nothing.
func TestSMTPStartTLS(t *testing.T) {
	f := newFakeSMTP(t, &fakeSMTP{startTLS: true})
	if err := sendWithin(t, f.mailer()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	data, cmds := f.data, strings.Join(f.cmds, "|")
	f.mu.Unlock()
	if !strings.Contains(data, "Date: ") || !strings.Contains(data, "Message-ID: <") || !strings.Contains(data, "\nline") ||
		!strings.Contains(cmds, "STARTTLS|EHLO") || strings.Index(cmds, "STARTTLS") > strings.Index(cmds, "MAIL") {
		t.Fatalf("commands %s\ndata %q", cmds, data)
	}

	g := newFakeSMTP(t, &fakeSMTP{startTLS: true})
	m := g.mailer()
	m.Roots = x509.NewCertPool() // trusts nothing
	if err := sendWithin(t, m); err == nil || mailErr(err) != "TLS" {
		t.Fatalf("an untrusted certificate: %v (%q)", err, mailErr(err))
	}
	if g.saw("MAIL") || g.saw("DATA") {
		t.Fatal("sent over an untrusted connection")
	}
}

// Port 465's way: TLS from the first byte, no STARTTLS.
func TestSMTPImplicitTLS(t *testing.T) {
	f := newFakeSMTP(t, &fakeSMTP{implicit: true})
	m := f.mailer()
	m.Implicit = true
	if err := sendWithin(t, m); err != nil {
		t.Fatal(err)
	}
	if f.saw("STARTTLS") || !f.saw("DATA") {
		t.Fatalf("commands %v", f.cmds)
	}
	// a server that speaks plain on the TLS port: no mail
	g := newFakeSMTP(t, &fakeSMTP{startTLS: true})
	m = g.mailer()
	m.Implicit, m.Dial = true, 2*time.Second
	if err := sendWithin(t, m); err == nil || g.saw("MAIL") {
		t.Fatalf("plain on the TLS port: %v", err)
	}
}

// A server that stops answering ends the mail at the step's deadline: after
// the connection, and after DATA.
func TestSMTPStalledServer(t *testing.T) {
	for _, stall := range []string{"greeting", "data"} {
		t.Run(stall, func(t *testing.T) {
			f := newFakeSMTP(t, &fakeSMTP{startTLS: true, stall: stall})
			m := f.mailer()
			m.Step = 200 * time.Millisecond
			if err := sendWithin(t, m); err == nil || mailErr(err) != "timeout" {
				t.Fatalf("err %v (%q)", err, mailErr(err))
			}
		})
	}
}

// The plain setting, for a relay on this machine: no TLS and no STARTTLS.
func TestSMTPPlainLocalRelay(t *testing.T) {
	f := newFakeSMTP(t, &fakeSMTP{})
	m := f.mailer()
	m.Cfg.PlainLocalRelay = true
	if err := sendWithin(t, m); err != nil {
		t.Fatal(err)
	}
	if !f.saw("DATA") || f.saw("STARTTLS") {
		t.Fatalf("commands %v", f.cmds)
	}
	// and the port is the configured one
	if !strings.HasSuffix(net.JoinHostPort(m.Cfg.Host, strconv.Itoa(m.Cfg.Port)), ":"+strconv.Itoa(f.port)) {
		t.Fatal("port")
	}
}

// The plain relay takes a login too, on every loopback host the setting
// allows: Go's PlainAuth sends a password without TLS only to a server named
// localhost, 127.0.0.1 or ::1, so a relay at 127.0.0.2 or [::1] would be
// refused the login with "unencrypted connection".
func TestSMTPPlainLocalRelayAuth(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "127.0.0.2", "[::1]"} {
		t.Run(host, func(t *testing.T) {
			f := newFakeSMTP(t, &fakeSMTP{auth: true, listen: strings.Trim(host, "[]")})
			m := f.mailer()
			m.Cfg.Host, m.Cfg.Username, m.Cfg.PlainLocalRelay = host, "relay", true
			if err := sendWithin(t, m); err != nil {
				t.Fatalf("%s: %v", host, err)
			}
			if !f.saw("AUTH PLAIN") || !f.saw("DATA") || f.saw("STARTTLS") {
				t.Fatalf("commands %v", f.cmds)
			}
		})
	}
}
