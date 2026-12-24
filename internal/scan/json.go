package scan

import (
	"context"
	"encoding/json"
	"io"
	"slices"
	"strings"
)

// feed hands a file that is no XML to its decoder, at most to the end of a line
// at a time: what the decoder finds broken is in the line it read last. look
// sees every byte before the decoder and says whether to pass it on: a decoder
// holds a value in memory before anybody can ask how long it is.
type feed struct {
	src  *source
	look func(b byte) (pass bool, err error)
	line int  // that of the byte read last
	next bool // the next byte begins another line
	err  error
}

func newFeed(src *source, look func(byte) (bool, error)) *feed {
	return &feed{src: src, look: look, line: src.line}
}

func (f *feed) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) && f.err == nil {
		if len(f.src.ready) == 0 {
			if f.err = f.src.fill(); f.err != nil {
				break
			}
		}
		if f.next {
			f.line++
			f.next = false
		}
		b := f.src.ready[0]
		f.src.ready = f.src.ready[1:]
		var pass bool
		if pass, f.err = f.look(b); f.err != nil {
			break
		}
		if pass {
			p[n] = b
			n++
		}
		if f.next = b == '\n'; f.next && n > 0 {
			return n, nil
		}
	}
	if f.err != nil && f.err != io.EOF {
		f.src.err = f.err
		return 0, f.err
	}
	if n > 0 {
		return n, nil
	}
	return 0, f.err
}

// broken is the error of a decoder that reads f: what stopped the reading, else
// where the file is broken.
func (f *feed) broken() error {
	if f.src.err != nil {
		return f.src.err
	}
	return brokenAt(f.line)
}

// lookJSON holds every value to the limit of one, and passes on one character
// of the white space between values: a decoder keeps all of it.
func lookJSON(lim limits) func(byte) (bool, error) {
	var (
		text, escaped, space bool
		n                    int64 // the bytes of the value
	)
	return func(b byte) (bool, error) {
		switch {
		case text && escaped:
			escaped = false
		case text && b == '\\':
			escaped = true
		case b == '"':
			text, space, n = !text, false, 0
			return true, nil
		case text:
		case b == ' ' || b == '\t' || b == '\n' || b == '\r':
			pass := !space
			space, n = true, 0
			return pass, nil
		case strings.IndexByte("{}[],:", b) >= 0:
			space, n = false, 0
			return true, nil
		}
		space = false
		if n++; n > lim.token {
			return false, &Error{"one value is larger than " + size(lim.token)}
		}
		return true, nil
	}
}

// jsonTool takes the values of one scanner's file from walkJSON. path is the
// keys around a value, "info/name", "" for a whole document. The values of a
// list have the path of the list.
type jsonTool interface {
	object(path string) // one begins
	value(path, v string) error
	end(path string) error // an object ended
	result() (Result, error)
}

// jsonLevel is an open object or list; at is the length of its path.
type jsonLevel struct {
	object, key bool // key: the key of the next value is read
	at          int
}

// walkJSON reads a file of JSON documents to its end, value by value. The
// first key says which tool wrote it.
func walkJSON(ctx context.Context, src *source) (Result, error) {
	in := newFeed(src, lookJSON(src.lim))
	d := json.NewDecoder(in)
	d.UseNumber()
	var (
		to   jsonTool
		open []jsonLevel
		path []byte
	)
	for n := 0; ; n++ {
		if n%1000 == 0 {
			if err := ctx.Err(); err != nil {
				return Result{}, err
			}
		}
		tok, err := d.Token()
		if err == io.EOF && len(open) == 0 && src.err == nil {
			break
		}
		if err != nil {
			return Result{}, in.broken()
		}
		if len(open) == 0 && tok != json.Delim('{') || len(open) == 0 && to != nil && !severalDocuments(to) {
			return Result{}, in.broken()
		}
		switch t := tok.(type) {
		case json.Delim:
			if t == '{' || t == '[' {
				if len(open) >= src.lim.depth {
					return Result{}, &Error{"more than " + Thousands(src.lim.depth) + " levels deep"}
				}
				open = append(open, jsonLevel{object: t == '{', at: len(path)})
				if t == '{' && to != nil {
					to.object(string(path))
				}
				continue
			}
			last := open[len(open)-1]
			open, path = open[:len(open)-1], path[:last.at]
			if !last.object {
				break
			}
			if to == nil {
				return Result{}, errNoScan
			}
			if err := to.end(string(path)); err != nil {
				return Result{}, err
			}
		case string:
			if top := &open[len(open)-1]; top.object && !top.key {
				if to == nil {
					to = jsonToolOf(t, src.lim)
					to.object("")
				}
				if len(path) > 0 {
					path = append(path, '/')
				}
				path, top.key = append(path, keyName(t)...), true
				continue
			}
			err = to.value(string(path), t)
		case json.Number:
			err = to.value(string(path), t.String())
		case bool:
			v := "false"
			if t {
				v = "true"
			}
			err = to.value(string(path), v)
		}
		if err != nil {
			return Result{}, err
		}
		if len(open) > 0 { // a value ended: the next key takes the place of its key
			top := &open[len(open)-1]
			path, top.key = path[:top.at], false
		}
	}
	return to.result()
}

// jsonToolOf is the reader of a file whose first key is key.
func jsonToolOf(key string, lim limits) jsonTool {
	list := issueList{lim: lim, byKey: map[string]int{}}
	if slices.Contains(sarifKeys, key) {
		return &sarifFile{issueList: list}
	}
	return &nucleiFile{issueList: list}
}

// severalDocuments says whether a tool writes one document after another.
func severalDocuments(to jsonTool) bool {
	_, ok := to.(*nucleiFile)
	return ok
}

// keyName is a key as a part of a path: one no reader knows, when it could
// stand for two parts or is long.
func keyName(s string) string {
	if len(s) > 64 || strings.Contains(s, "/") {
		return "?"
	}
	return s
}

// hold is as much of v as is held in memory, without the rest of what v was
// read with.
func hold(v string) string {
	if len(v) > maxHeld {
		v = strings.ToValidUTF8(v[:maxHeld], "") // it can end in the middle of a character
	}
	return strings.Clone(v)
}

// namedSeverity is a severity in words as YARS has it, "" for one it does not
// know.
func namedSeverity(s string) string {
	switch s = strings.ToLower(strings.TrimSpace(s)); s {
	case "informational", "information":
		return "info"
	}
	if slices.Contains([]string{"critical", "high", "medium", "low", "info"}, s) {
		return s
	}
	return ""
}
