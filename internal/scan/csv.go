package scan

import (
	"bytes"
	"cmp"
	"context"
	"encoding/csv"
	"errors"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/abno525/yars/internal/finding"
)

// csvColumns are the columns a CSV file can have. Only title is needed.
var csvColumns = []string{"title", "severity", "host", "url", "port", "id", "description", "solution", "references", "evidence"}

// maxCSVHead is the most bytes of the line that names the columns.
const maxCSVHead = 4096

// errAt refuses a file for what is in line.
func errAt(line int, what string) error {
	return &Error{"line " + strconv.Itoa(line) + ": " + what}
}

const errFewValues = "not as many values as columns"

// csvHead reads the columns, in their order, and the separator out of the first
// line. The file is known by them: errNoScan when it names none of csvColumns.
func csvHead(src *source) (cols []string, sep rune, err error) {
	head, err := src.r.Peek(maxCSVHead)
	if err != nil && err != io.EOF {
		return nil, 0, err
	}
	head, _, ended := bytes.Cut(head, []byte("\n"))
	sep = ','
	if bytes.IndexByte(head, ';') >= 0 {
		sep = ';'
	}
	known := false
	for name := range strings.SplitSeq(string(head), string(sep)) {
		name = strings.Trim(strings.TrimSpace(name), `"`)
		cols = append(cols, strings.TrimSpace(name))
		known = known || slices.Contains(csvColumns, strings.ToLower(strings.TrimSpace(name)))
	}
	switch {
	case !known, !ended && len(head) == maxCSVHead:
		return nil, 0, errNoScan
	case !utf8.Valid(head):
		return nil, 0, errNotUTF8
	}
	for i, name := range cols {
		cols[i] = strings.ToLower(name)
		switch {
		case name == "":
			return nil, 0, &Error{"a column has no name"}
		case !slices.Contains(csvColumns, cols[i]):
			// the one refusal that repeats a word of the file: who sent it has to
			// find the column
			return nil, 0, &Error{"unknown column: " + Line(name, 40)}
		case slices.Contains(cols[:i], cols[i]):
			return nil, 0, &Error{"column " + cols[i] + " is there twice"}
		}
	}
	if !slices.Contains(cols, "title") {
		return nil, 0, &Error{"no column title"}
	}
	return cols, sep, nil
}

// readCSV reads a CSV file: a line that names the columns, then a row for each
// issue on each asset.
func readCSV(ctx context.Context, src *source) (Result, error) {
	cols, sep, err := csvHead(src)
	if err != nil {
		return Result{}, err
	}
	in := newFeed(src, nil)
	in.look = lookCSV(in, byte(sep), len(cols))
	r := csv.NewReader(in)
	r.Comma, r.FieldsPerRecord, r.ReuseRecord = sep, len(cols), true
	f := &issueList{lim: src.lim, byKey: map[string]int{}}
	at := make(map[string]int, len(cols))
	for i, name := range cols {
		at[name] = i
	}
	for n := 0; ; n++ {
		if n%1000 == 0 {
			if err := ctx.Err(); err != nil {
				return Result{}, err
			}
		}
		row, err := r.Read()
		if err == io.EOF && src.err == nil {
			break
		}
		if err != nil {
			var pe *csv.ParseError
			switch {
			case src.err != nil || !errors.As(err, &pe):
				return Result{}, in.broken()
			case errors.Is(err, csv.ErrFieldCount):
				return Result{}, errAt(src.line-1+pe.StartLine, errFewValues)
			}
			return Result{}, brokenAt(src.line - 1 + pe.Line)
		}
		if n == 0 || !slices.ContainsFunc(row, func(v string) bool { return strings.TrimSpace(v) != "" }) {
			continue
		}
		line, _ := r.FieldPos(0)
		if err := f.addRow(src.line-1+line, func(name string) string {
			if i, ok := at[name]; ok {
				return hold(row[i])
			}
			return ""
		}); err != nil {
			return Result{}, err
		}
	}
	return f.list("csv")
}

// lookCSV holds a row to the limit of one value and to the number of columns:
// the decoder keeps the whole row, and some bytes more for each value.
func lookCSV(in *feed, sep byte, cols int) func(byte) (bool, error) {
	var (
		quoted bool
		n      int64
		values = 1
	)
	return func(b byte) (bool, error) {
		if in.src.bad {
			return false, errNotUTF8
		}
		if b == '\n' && !quoted {
			n, values = 0, 1
			return true, nil
		}
		if n++; n > in.src.lim.token {
			return false, &Error{"one row is larger than " + size(in.src.lim.token)}
		}
		switch {
		case b == '"':
			quoted = !quoted
		case b == sep && !quoted:
			if values++; values > cols {
				return false, errAt(in.line, errFewValues)
			}
		}
		return true, nil
	}
}

// onlyRefs says whether s has no word but those issueRefs.find takes.
func onlyRefs(s string) bool {
	var rest []string
	for w := range strings.FieldsSeq(s) {
		if cleanURL(strings.TrimRight(w, ",;")) == "" {
			rest = append(rest, w)
		}
	}
	s = strings.Join(rest, " ")
	for _, re := range []*regexp.Regexp{cveTextRe, cweTextRe, owaspTextRe} {
		s = re.ReplaceAllString(s, "")
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) })
}

// addRow puts a row to its issue. The rows are written by hand or by a script,
// so what no finding would take is refused, not left out.
func (f *issueList) addRow(line int, v func(column string) string) error {
	title := Line(v("title"), maxTitle)
	if title == "" {
		return errAt(line, "no title")
	}
	sev := "info"
	if s := strings.TrimSpace(v("severity")); s != "" {
		if sev = namedSeverity(s); sev == "" {
			return errAt(line, "unknown severity")
		}
	}
	a := finding.Asset{Host: assetHost(v("host")), URL: assetURL(v("url"))}
	if a.Host == "" && Line(v("host"), 1) != "" {
		return errAt(line, "host is too long")
	}
	if a.URL == "" && Line(v("url"), 1) != "" {
		return errAt(line, "URL needs a scheme and a host")
	}
	if p := strings.TrimSpace(v("port")); p != "" && p != "0" {
		if a.Port = port(p); a.Port == "" {
			return errAt(line, "port must be 1 to 65535")
		}
		if a.Host == "" && a.URL == "" {
			return errAt(line, "port needs a host or a URL")
		}
	}
	if !onlyRefs(v("references")) {
		return errAt(line, "references must be links or CVE, CWE and OWASP IDs")
	}
	e := entry{key: cmp.Or(Line(v("id"), 2*maxHost), strings.ToLower(title)), title: title, severity: sev, description: v("description"), solution: v("solution"),
		evidence: func() string { return evidence(place(a), Code(v("evidence"))) }}
	e.refs.find(v("references"))
	i, err := f.put(e)
	if err != nil || a.Host == "" && a.URL == "" {
		return err
	}
	return f.asset(i, a)
}
