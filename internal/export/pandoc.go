package export

import (
	"context"
	"errors"
	"fmt"
	"mime"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/program"
)

var extOf = map[string]string{"markdown": "md", "gfm": "md", "commonmark": "md", "html5": "html", "plain": "txt", "latex": "tex", "docx": "docx", "pdf": "pdf", "odt": "odt", "html": "html", "pptx": "pptx", "rtf": "rtf", "epub": "epub"}

// typeOf is the content type of each extension pandoc and Data write here, so a
// download does not depend on the server's mime table (which may lack
// docx, odt or md); others fall back to that table.
var typeOf = map[string]string{
	"docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	"pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
	"odt":  "application/vnd.oasis.opendocument.text", "epub": "application/epub+zip", "rtf": "application/rtf",
	"pdf": "application/pdf", "md": "text/markdown; charset=utf-8", "html": "text/html; charset=utf-8",
	"txt": "text/plain; charset=utf-8", "tex": "application/x-tex",
	"csv": "text/csv; charset=utf-8", "json": "application/json", "sarif": "application/sarif+json",
}

func (r *Runner) pandoc(ctx context.Context, e Exporter, in Input) (Result, error) {
	if r.PandocPath == "" {
		return Result{}, errors.New("pandoc is not installed on the server")
	}
	if in.BrandErr != nil { // every report has the brand's words and dates
		return Result{}, in.BrandErr
	}
	if err := in.Unread(); err != nil {
		return Result{}, err
	}
	base := baseFormat(e.Format) // the format without its extensions
	if base == "pdf" {
		// Run holds a PDF worker; this is the PDF's own time limit
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.pdfLimit())
		defer cancel()
	}
	ext := extOf[base]
	if ext == "" {
		ext = base
	}
	tmp, err := os.MkdirTemp("", "yars-export-")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(tmp)
	out := filepath.Join(tmp, "report."+ext)
	// both go to pandoc as arguments too
	in.Engagement.Name, in.Engagement.Client = xmlChars(in.Engagement.Name), xmlChars(in.Engagement.Client)
	// pandoc reads the same sanitised XHTML as the Confluence export: raw
	// HTML from findings is already escaped, and YARS's own <br/> in table
	// cells becomes a real line break in every output format.
	// --sandbox: pandoc may not read or fetch anything but its arguments. The
	// finding's attachments are in the text as data URIs; the themes' filters
	// read them from tmp, which is the folder pandoc runs in.
	args := []string{"--sandbox", "-f", "html", "-o", out, "--standalone"}
	word := base == "docx" && e.Template == "" // the Word theme
	if !word {                                 // its cover has both; pandoc would print them over it
		args = append(args, "--metadata", "title="+in.Engagement.Name)
		if sub := in.subtitle(); sub != "" {
			args = append(args, "--metadata", "subtitle="+sub)
		}
	}
	if base != "pdf" { // pdf: pandoc picks the writer from the extension
		args = append(args, "-t", e.Format)
	}
	var body string
	pics := &pictures{dir: tmp}
	switch {
	case e.Template != "":
		p, err := r.safePath(e.Template)
		if err != nil {
			return Result{}, err
		}
		switch base {
		case "docx", "odt", "pptx":
			args = append(args, "--reference-doc="+p)
		default:
			args = append(args, "--template="+p)
		}
		body = XHTML(in, false)
	case word:
		theme, err := wordArgs(tmp, in)
		if err != nil {
			return Result{}, err
		}
		args = append(args, theme...)
		e.Args = slices.DeleteFunc(slices.Clone(e.Args), wordOwn)
		in.strictImages, in.word, in.imageSrc = true, true, pics.add
		body = Report(in)
	case base == "pdf":
		// the theme: report structure, embedded template and filter, xelatex,
		// in the engagement's brand
		tpl, lua, err := writeTheme(tmp)
		if err != nil {
			return Result{}, err
		}
		brand, err := brandArgs(tmp, in.Brand)
		if err != nil {
			return Result{}, err
		}
		args = append(args, "--template="+tpl, "--lua-filter="+lua, "--pdf-engine=xelatex", "--metadata", "client="+in.Engagement.Client, "--metadata", "yars-contents="+in.t(wContents))
		args = append(args, brand...)
		if in.Issue != nil {
			args = append(args, "--metadata", "issue="+in.Issue.head(in.Brand.Words))
		}
		in.strictImages, in.imageSrc = true, pics.add
		body = Report(in)
	default:
		body = XHTML(in, false)
	}
	if pics.err != nil {
		return Result{}, pics.err
	}
	if base != "pdf" || e.Template != "" { // the PDF theme has its words above
		args = append(args, languageArgs(in, e.Args, base == "pdf")...)
	}
	args = append(args, e.Args...)
	input := "<html><body>\n" + xmlChars(body) + "</body></html>\n"
	run := func(args []string) (string, error) {
		cmd := program.Command(ctx, killWait, r.PandocPath, args...)
		cmd.Dir = tmp
		// no server secrets; LANG: pandoc reads its arguments (titles) as UTF-8
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + tmp, "TMPDIR=" + tmp, "LANG=C.UTF-8"}
		cmd.Stdin = strings.NewReader(input)
		stderr := &program.Output{Max: 1 << 20}
		cmd.Stderr = stderr
		err := program.Run(cmd)
		return stderr.String(), err
	}
	stderr, err := run(args)
	if err != nil && strings.Contains(stderr, "Could not find data file") {
		// Some pandoc builds can't load their own data files under
		// --sandbox. Raw HTML is escaped and every picture is inlined, a
		// file in tmp or removed, so retry unsandboxed with tmp alone to read.
		args = append(slices.DeleteFunc(slices.Clone(args), func(a string) bool { return a == "--sandbox" }), "--resource-path="+tmp)
		stderr, err = run(args)
	}
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return Result{}, ErrTimedOut
		}
		if ctx.Err() != nil { // the request went away, or the server stops
			return Result{}, errors.New("export cancelled")
		}
		return Result{}, fmt.Errorf("pandoc failed: %v: %s", err, tail(stderr))
	}
	info, err := os.Stat(out)
	if err != nil {
		return Result{}, fmt.Errorf("pandoc produced no output: %s", tail(stderr))
	}
	if info.Size() > maxOutput {
		return Result{}, errors.New("pandoc output too large")
	}
	data, err := os.ReadFile(out)
	if err == nil && word {
		data, err = finishWord(data, in.Engagement.Name)
	}
	if err != nil {
		return Result{}, err
	}
	return Result{Filename: in.Engagement.ID + "." + ext, ContentType: contentType(ext), Data: data}, nil
}

// languageArgs tell pandoc the report's language and its word over the contents
// that the destination's own arguments, own, ask for. What own sets itself is
// left to it: pandoc makes a list of a metadata key that is given twice. A PDF
// gets the word alone: with a language LaTeX would load packages that the server
// may not have, so its rules for the ends of lines stay the English ones.
func languageArgs(in Input, own []string, pdf bool) []string {
	if in.Brand.Language == "" {
		return nil
	}
	var out []string
	add := func(key, value string) {
		if !slices.ContainsFunc(own, func(a string) bool {
			_, set, _ := strings.Cut(a, "=")
			i := strings.IndexAny(set, ":=")
			return i >= 0 && set[:i] == key
		}) {
			out = append(out, "--metadata", key+"="+value)
		}
	}
	if !pdf {
		add("lang", in.Brand.Language)
	}
	if slices.Contains(own, "--toc") || slices.Contains(own, "--table-of-contents") {
		add("toc-title", in.t(wContents))
	}
	return out
}

// ContentTypeOf is the content type of the file filename, by its extension.
func ContentTypeOf(filename string) string {
	return contentType(strings.TrimPrefix(filepath.Ext(filename), "."))
}

// contentType is a file extension's type: YARS's own, else the mime
// table's, else bytes.
func contentType(ext string) string {
	if ct := typeOf[ext]; ct != "" {
		return ct
	}
	if ct := mime.TypeByExtension("." + ext); ct != "" {
		return ct
	}
	return "application/octet-stream"
}
