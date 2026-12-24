package scan

import (
	"bufio"
	"context"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/abno525/yars/internal/finding"
)

// MaxFile is the largest file read.
const MaxFile = 1 << 30

// Issue is one scanner issue with every asset it was found on. The texts are
// Markdown (Text, Code).
type Issue struct {
	Key      string // the scanner's own ID of the issue
	Title    string // one line, at most 200 characters
	Severity string // one of config.RatingSeverities
	Score    string // the scanner's CVSS score, as it wrote it ("" = none)

	Description, Solution, Refs, Evidence string

	Assets []finding.Asset // each once (Asset.Key), in the file's order
}

// Result is what a file holds.
type Result struct {
	Tool   string // "nessus", "burp", "nmap", "nuclei", "csv", or "sarif:" and the tool's name
	Issues []Issue
	Assets int
}

// Error is why a file is refused, in words for the person who sent it. Of the
// file it quotes an unknown CSV column only, so it is for the page and no log.
type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }

// ErrTooLarge refuses a file over MaxFile.
var ErrTooLarge = &Error{"the file is larger than " + size(MaxFile)}

var (
	errNoScan   = &Error{"not a Nessus, Burp, Nmap, Nuclei, SARIF or CSV file"}
	errNotUTF8  = &Error{"the file is not UTF-8"}
	errNoIssues = &Error{"no issues in the file"}
)

// brokenAt refuses a file that cannot be read from line on.
func brokenAt(line int) error {
	return &Error{"the file is broken at line " + strconv.Itoa(line)}
}

// limits are the caps of one Read; tests set lower ones. token is the most
// bytes of one value, tag that of one tag with its attributes (each costs
// many times its bytes in memory), kept that of everything that stays.
type limits struct {
	depth, issues, assets  int
	file, token, tag, kept int64
}

var defaultLimits = limits{depth: 64, issues: 5000, assets: 250000, file: MaxFile, token: 32 << 20, tag: 1 << 20, kept: 64 << 20}

// Read reads a scanner's file to its end. A file that is refused is an
// *Error; a failed read of r is returned as it is.
func Read(ctx context.Context, r io.Reader) (Result, error) {
	return read(ctx, r, defaultLimits)
}

func read(ctx context.Context, r io.Reader, lim limits) (Result, error) {
	src := &source{r: bufio.NewReaderSize(r, 64<<10), lim: lim}
	first, err := src.start()
	switch {
	case err != nil:
		return Result{}, err
	case first == '<':
		return walk(ctx, src)
	case first == '{':
		return walkJSON(ctx, src)
	}
	return readCSV(ctx, src)
}

// size is n bytes in words: "32 MB".
func size(n int64) string {
	for _, u := range []struct {
		n    int64
		name string
	}{{1 << 30, " GB"}, {1 << 20, " MB"}, {1 << 10, " KB"}} {
		if n >= u.n {
			return strconv.FormatInt(n/u.n, 10) + u.name
		}
	}
	return strconv.FormatInt(n, 10) + " B"
}

// Thousands is n with commas: "250,000".
func Thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// source hands a file to encoding/xml byte by byte (io.ByteReader: the
// decoder then puts no buffer of its own before it), under the limits of the
// file and of one token. What XML does not allow is replaced: tools write raw
// control bytes and broken UTF-8 into their output, and the decoder would
// refuse the whole file for one.
type source struct {
	r     *bufio.Reader
	lim   limits
	file  int64   // bytes read
	token int64   // bytes of the current token (next sets it back)
	head  [2]byte // how the token begins
	last  byte
	ready []byte // read, not handed on yet
	rune  [utf8.UTFMax]byte
	line  int   // the one the file begins in
	bad   bool  // a byte was no UTF-8
	err   error // the first one that is not the end of the file
}

// next starts a new token. The decoder has read the "<" that ended a text by
// then.
func (s *source) next() {
	s.token, s.head = 0, [2]byte{}
	if s.last == '<' {
		s.token, s.head[0] = 1, '<'
	}
}

func (s *source) fail(err error) (byte, error) {
	if err != io.EOF {
		s.err = err
	}
	return 0, err
}

func (s *source) ReadByte() (byte, error) {
	if len(s.ready) == 0 {
		if err := s.fill(); err != nil {
			return s.fail(err)
		}
	}
	b := s.ready[0]
	s.ready = s.ready[1:]
	if s.token < 2 {
		s.head[s.token] = b
	}
	s.token++
	s.last = b
	switch {
	case s.token > s.lim.token:
		return s.fail(&Error{"one value is larger than " + size(s.lim.token)})
	case s.token > s.lim.tag && s.head[0] == '<' && s.head[1] != '!':
		return s.fail(&Error{"one tag is larger than " + size(s.lim.tag)})
	}
	return b, nil
}

// Read is for io.Reader, which the decoder asks for; it reads by ReadByte.
func (s *source) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	b, err := s.ReadByte()
	if err != nil {
		return 0, err
	}
	p[0] = b
	return 1, nil
}

// fill reads the next character of the file.
func (s *source) fill() error {
	r, n, err := s.r.ReadRune()
	if err != nil {
		return err
	}
	if s.file += int64(n); s.file > s.lim.file {
		return ErrTooLarge
	}
	if r < 0x20 && r != '\t' && r != '\n' && r != '\r' || r == 0xFFFE || r == 0xFFFF {
		r = ' '
	}
	// a byte that is no UTF-8 is U+FFFD by now
	s.bad = s.bad || r == utf8.RuneError && n == 1
	s.ready = utf8.AppendRune(s.rune[:0], r)
	return nil
}

var (
	declRe     = regexp.MustCompile(`^<\?xml[ \t\r\n]`)
	encodingRe = regexp.MustCompile(`[ \t\r\n]encoding[ \t\r\n]*=[ \t\r\n]*["']([^"']*)["']`)
)

// start checks how the file begins, returns its first byte that is no white
// space, and leaves an XML declaration out: the decoder refuses version 1.1 and
// every encoding it does not know. The line breaks up to its end stay, so a
// line has the number it has in the file.
func (s *source) start() (first byte, err error) {
	head, err := s.r.Peek(3)
	if len(head) == 0 && err != nil && err != io.EOF {
		return 0, err
	}
	switch h := string(head); {
	case h == "\xef\xbb\xbf":
		s.r.Discard(3)
		s.file += 3
	case strings.HasPrefix(h, "\xff\xfe"), strings.HasPrefix(h, "\xfe\xff"), len(h) > 1 && (h[0] == 0) != (h[1] == 0):
		return 0, errNotUTF8
	}
	var lines []byte
	for {
		b, err := s.r.ReadByte()
		if err == io.EOF {
			return 0, errNoScan
		}
		if err != nil {
			return 0, err
		}
		if s.file++; s.file > s.lim.file {
			return 0, ErrTooLarge
		}
		if b == '\n' {
			if len(lines) < 1000 {
				lines = append(lines, b)
				continue
			}
			return 0, errNoScan
		}
		if b == ' ' || b == '\t' || b == '\r' {
			continue
		}
		s.r.UnreadByte()
		s.file--
		first = b
		break
	}
	s.line = len(lines) + 1
	if first != '<' {
		return first, nil
	}
	// as many bytes of the declaration as there are, at most 200
	head, err = s.r.Peek(200)
	if err != nil && err != io.EOF {
		return 0, err
	}
	if declRe.Match(head) {
		decl, _, ok := strings.Cut(string(head), "?>")
		if !ok {
			return 0, brokenAt(s.line)
		}
		if m := encodingRe.FindStringSubmatch(decl); m != nil {
			switch strings.ToLower(m[1]) {
			case "utf-8", "utf8", "us-ascii", "ascii":
			default:
				return 0, errNotUTF8
			}
		}
		s.r.Discard(len(decl) + 2)
		s.file += int64(len(decl) + 2)
		lines = append(lines, strings.Repeat("\n", strings.Count(decl, "\n"))...)
	}
	s.ready = lines
	return first, nil
}
