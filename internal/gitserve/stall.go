package gitserve

import (
	"io"
	"net/http"
	"time"
)

// DefaultIdleTimeout is how long a git request may send nothing, or take
// nothing, before it is cut.
const DefaultIdleTimeout = 2 * time.Minute

// idle is the server's idle time.
func (s *Server) idle() time.Duration {
	if s.IdleTimeout > 0 {
		return s.IdleTimeout
	}
	return DefaultIdleTimeout
}

// idleReader reads a request body under an idle deadline: before each read
// the deadline (set: the connection's read deadline) moves idle ahead. A
// body that keeps coming is never cut, however large and however slow; one
// that stops ends with the connection's timeout. n counts the bytes read.
type idleReader struct {
	r    io.Reader
	idle time.Duration
	set  func(time.Time) error
	n    int64
}

func (d *idleReader) Read(p []byte) (int, error) {
	d.set(time.Now().Add(d.idle)) // an error: not a net/http connection (tests)
	n, err := d.r.Read(p)
	d.n += int64(n)
	return n, err
}

// idleWriter writes an answer under an idle deadline: before each write the
// connection's write deadline moves idle ahead. A client that keeps reading
// is never cut; one that stops ends the request. The time git works without
// writing is not limited.
type idleWriter struct {
	http.ResponseWriter
	rc   *http.ResponseController
	idle time.Duration
}

func (i *idleWriter) Write(p []byte) (int, error) {
	i.rc.SetWriteDeadline(time.Now().Add(i.idle))
	return i.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the connection.
func (i *idleWriter) Unwrap() http.ResponseWriter { return i.ResponseWriter }
