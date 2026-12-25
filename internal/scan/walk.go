package scan

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
)

// tool takes the elements of one scanner's file from walk. path holds the
// names of the elements around the one at hand, never its own.
type tool interface {
	// start says as what the element's own text is collected, "" for one that
	// is passed over.
	start(path []string, t xml.StartElement) string
	// value takes a collected text when its element ends.
	value(field string, v value)
	// end is called for every element that ends, after its value.
	end(path []string) error
	result() (Result, error)
}

// value is the text of an element: at most maxHeld bytes of it are held.
type value struct {
	text string
	cut  bool  // there was more
	code int64 // the characters of the whole text without white space and "=", as base64 counts them
}

// walk reads a file to its end. Its first element says which tool wrote it.
func walk(ctx context.Context, src *source) (Result, error) {
	d := xml.NewDecoder(src)
	var (
		to    tool
		path  []string // the open elements
		field string   // what is being collected ("" = nothing)
		at    int      // how many elements are around its element
		text  []byte   // what is held of it
		total int64    // its bytes in all
		code  int64
	)
	for n := 0; ; n++ {
		if n%1000 == 0 {
			if err := ctx.Err(); err != nil {
				return Result{}, err
			}
		}
		src.next()
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Result{}, tokenErr(d, src, err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(path) == 0 {
				if to != nil {
					line, _ := d.InputPos()
					return Result{}, brokenAt(line)
				}
				if to = toolOf(t.Name.Local, src.lim); to == nil {
					return Result{}, errNoScan
				}
			}
			if len(path) >= src.lim.depth {
				return Result{}, &Error{"more than " + Thousands(src.lim.depth) + " levels deep"}
			}
			if field == "" {
				field, at = to.start(path, t), len(path)
			}
			path = append(path, t.Name.Local)
		case xml.CharData:
			if field == "" || len(path) != at+1 {
				continue
			}
			// a value can come in pieces (CDATA, a comment between)
			if total += int64(len(t)); total > src.lim.token {
				return Result{}, &Error{"one value is larger than " + size(src.lim.token)}
			}
			text = append(text, t[:min(len(t), maxHeld-len(text))]...)
			for _, c := range t {
				if c > ' ' && c != '=' {
					code++
				}
			}
		case xml.EndElement:
			path = path[:len(path)-1]
			if field != "" && len(path) == at {
				to.value(field, value{text: string(text), cut: total > int64(len(text)), code: code})
				field, text, total, code = "", text[:0], 0, 0
			}
			if err := to.end(path); err != nil {
				return Result{}, err
			}
		}
	}
	if to == nil {
		return Result{}, errNoScan
	}
	return to.result()
}

// tokenErr is the error of a token: what stopped the reading, else where the
// file is broken. The decoder's own words can quote the file.
func tokenErr(d *xml.Decoder, src *source, err error) error {
	if src.err != nil {
		return src.err
	}
	line, _ := d.InputPos()
	var se *xml.SyntaxError
	if errors.As(err, &se) {
		line = se.Line
	}
	return brokenAt(line)
}

func attr(t xml.StartElement, name string) string {
	for _, a := range t.Attr {
		if a.Name.Local == name && a.Name.Space == "" {
			return a.Value
		}
	}
	return ""
}

// toolOf is the reader of a file whose first element is root, nil for a file
// no reader knows.
func toolOf(root string, lim limits) tool {
	list := issueList{lim: lim, byKey: map[string]int{}}
	switch root {
	case nessusRoot:
		return &nessusFile{issueList: list}
	case burpRoot:
		return &burpFile{issueList: list}
	case nmapRoot:
		return &nmapFile{issueList: list}
	}
	return nil
}
