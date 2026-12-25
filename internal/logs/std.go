package logs

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"unicode/utf8"
)

// StdHandler makes the lines of a library that writes free text through the
// standard logger (net/http's ErrorLog, net/http/cgi) lines of l: each
// becomes one record with the constant message msg and the library's text
// in err. net/http writes a handler's panic and its stack trace in one
// text: the trace goes in stack, which holds a whole trace (stackMax) where
// err is cut as any value. Use it as
// slog.NewLogLogger(logs.StdHandler(l, msg), level).
func StdHandler(l *slog.Logger, msg string) slog.Handler { return stdHandler{Or(l), msg} }

type stdHandler struct {
	to  *slog.Logger
	msg string
}

func (h stdHandler) Enabled(ctx context.Context, lv slog.Level) bool { return h.to.Enabled(ctx, lv) }
func (h stdHandler) Handle(ctx context.Context, r slog.Record) error {
	text := strings.TrimSpace(r.Message)
	// a trace starts on a line of its own: goroutine 52 [running]:
	if i := strings.Index(text, "\ngoroutine "); i >= 0 {
		h.to.LogAttrs(ctx, r.Level, h.msg, slog.String("err", strings.TrimSpace(text[:i])), slog.String(stackKey, text[i+1:]))
		return nil
	}
	h.to.LogAttrs(ctx, r.Level, h.msg, slog.String("err", text))
	return nil
}
func (h stdHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h stdHandler) WithGroup(string) slog.Handler      { return h }

// LineWriter is a writer whose every line becomes one record of l at level,
// with the constant message msg and the line in err (the stderr of a child
// process). Flush writes a last line that had no line break.
type LineWriter struct {
	to    *slog.Logger
	level slog.Level
	msg   string
	attrs []slog.Attr

	mu  sync.Mutex
	buf []byte
}

// NewLineWriter is a LineWriter on l; attrs go on every record.
func NewLineWriter(l *slog.Logger, level slog.Level, msg string, attrs ...slog.Attr) *LineWriter {
	return &LineWriter{to: Or(l), level: level, msg: msg, attrs: attrs}
}

// lineMax is the most of one line a LineWriter keeps before it writes it.
const lineMax = 8 << 10

func (w *LineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	for {
		if i := bytes.IndexByte(w.buf, '\n'); i >= 0 {
			w.line(w.buf[:i])
			w.buf = w.buf[i+1:]
			continue
		}
		if len(w.buf) < lineMax {
			break
		}
		n := wholeLetters(w.buf)
		w.line(w.buf[:n])
		w.buf = w.buf[n:]
	}
	return len(p), nil
}

// wholeLetters is the length of b without a letter at its end of which only the
// first bytes are there: the rest comes with the next write.
func wholeLetters(b []byte) int {
	for i := len(b) - 1; i >= max(0, len(b)-utf8.UTFMax); i-- {
		if utf8.RuneStart(b[i]) {
			if utf8.FullRune(b[i:]) {
				break
			}
			return i
		}
	}
	return len(b)
}

// Flush writes what is left of a line.
func (w *LineWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.line(w.buf)
	w.buf = nil
}

func (w *LineWriter) line(b []byte) {
	if s := strings.TrimSpace(string(b)); s != "" {
		w.to.LogAttrs(context.Background(), w.level, w.msg, append(w.attrs[:len(w.attrs):len(w.attrs)], slog.String("err", s))...)
	}
}
