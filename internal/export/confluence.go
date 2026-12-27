package export

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/render"
	"github.com/abno525/yars/internal/store"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/renderer"
	ghtml "github.com/yuin/goldmark/renderer/html"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"
)

type httpDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// md renders untrusted finding Markdown: raw HTML becomes text (rawText: no
// script, no Confluence macro), output is XHTML for the storage format.
// A body's headings sit below the finding's title and its section's.
var md = goldmark.New(goldmark.WithExtensions(render.GFM),
	goldmark.WithRendererOptions(ghtml.WithXHTML(), renderer.WithNodeRenderers(util.Prioritized(rawText{}, 100))),
	goldmark.WithParserOptions(parser.WithASTTransformers(util.Prioritized(headingFloor{}, 100))))

// headingFloor makes a body's # and ## headings h3: in a report a
// finding's title is the h1 and its sections are h2, so a heading written
// in a section is an h3 at most (the contents list holds h1 and h2 only).
type headingFloor struct{}

func (headingFloor) Transform(doc *ast.Document, _ text.Reader, _ parser.Context) {
	ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if h, ok := n.(*ast.Heading); ok && entering && h.Level < 3 {
			h.Level = 3
		}
		return ast.WalkContinue, nil
	})
}

var codeBlock = regexp.MustCompile(`(?s)<pre><code(?: class="language-([A-Za-z0-9_+-]+)")?>(.*?)</code></pre>`)

var checkbox = regexp.MustCompile(`<input (checked="" )?disabled="" type="checkbox" /> ?`)

// macros turns fenced code blocks into Confluence code macros, and a task
// list's checkboxes into ☐ and ☑ (storage format has no <input>).
func macros(x string) string {
	x = checkbox.ReplaceAllStringFunc(x, func(m string) string {
		if strings.Contains(m, "checked") {
			return "☑ "
		}
		return "☐ "
	})
	return codeBlock.ReplaceAllStringFunc(x, func(m string) string {
		sub := codeBlock.FindStringSubmatch(m)
		body := strings.ReplaceAll(html.UnescapeString(sub[2]), "]]>", "]]]]><![CDATA[>")
		lang := ""
		if sub[1] != "" {
			lang = `<ac:parameter ac:name="language">` + sub[1] + `</ac:parameter>`
		}
		return `<ac:structured-macro ac:name="code">` + lang + `<ac:plain-text-body><![CDATA[` + body + `]]></ac:plain-text-body></ac:structured-macro>`
	})
}

var imgTag = regexp.MustCompile(`<img src="([^"]*)" alt="([^"]*)"(?: title="[^"]*")? ?/?>`)
var attachmentRef = regexp.MustCompile(`^attachments/[A-Za-z0-9][A-Za-z0-9._-]*$`)

// attachmentLink is a link into attachments/ as md writes it.
var attachmentLink = regexp.MustCompile(`(?s)<a href="(attachments/[^"]*)"(?: title="[^"]*")?>(.*?)</a>`)

// linkNames writes a link to a file of the finding as the file's name, behind
// the link's text when that is another: a document has no such file beside it,
// so the link would lead nowhere. Every other link stays.
func linkNames(x string) string {
	return attachmentLink.ReplaceAllStringFunc(x, func(m string) string {
		sub := attachmentLink.FindStringSubmatch(m)
		if !attachmentRef.MatchString(sub[1]) {
			return m
		}
		file := path.Base(sub[1])
		name := "<code>" + file + "</code>"
		if sub[2] == file || sub[2] == name {
			return name
		}
		return sub[2] + " (" + name + ")"
	})
}

// picture reads the attachment rel of f, or of the report sections (f nil).
func (in Input) picture(f *finding.Finding, rel string) ([]byte, bool) {
	switch {
	case f == nil && in.ReportAttachment != nil:
		return in.ReportAttachment(rel)
	case f != nil && in.Attachment != nil:
		return in.Attachment(f, rel)
	}
	return nil, false
}

// pictureName is the name a picture of f, or of the report sections (f nil),
// has beside the others of a document. No finding's name can begin as the
// report's do: neither its ID nor fileSafe leaves a ~.
func pictureName(f *finding.Finding, rel string) string {
	if f == nil {
		return "report~" + path.Base(rel)
	}
	return fileSafe(f.Meta.ID) + "-" + path.Base(rel)
}

// images inlines the attachments of f, or of the report sections (f nil), as
// data URIs (a push shows them as attachments of the page) and removes every
// other image, so a report can never pull in server files or remote URLs. A
// BMP or WebP picture (an upload is stored as PNG; an earlier version may have
// left one) goes out as a PNG, named with .png added. The bytes decide whether
// a file is a picture (readable), and its name gets their ending: an earlier
// version kept a photo.jfif as it was. A text with a picture's name is removed,
// and so is evidence: what is read is its pointer. Links to attachments become
// names (linkNames) before the pictures' bytes make the text large.
func images(x string, f *finding.Finding, in Input) string {
	return imgTag.ReplaceAllStringFunc(linkNames(x), func(m string) string {
		sub := imgTag.FindStringSubmatch(m)
		src, alt := html.UnescapeString(sub[1]), sub[2]
		if attachmentRef.MatchString(src) {
			ct := ""
			data, ok := in.picture(f, src)
			if ok {
				data, ct, src, ok = readable(data, src)
			}
			if ok && (!in.strictImages && !in.preview || decodes(data)) {
				src = store.PictureName(src, data)
				if in.attach != nil {
					return `<ac:image ac:alt="` + alt + `"><ri:attachment ri:filename="` + html.EscapeString(in.attach(f, src, ct, data)) + `" /></ac:image>`
				}
				if in.strictImages {
					data = upright(data)
				}
				size := ""
				if in.word {
					size = wordSize(data)
				} else if in.preview {
					size = previewSize(data)
				}
				if in.imageSrc != nil {
					src = html.EscapeString(in.imageSrc(f, src, ct, data))
				} else {
					src = "data:" + ct + ";base64," + base64.StdEncoding.EncodeToString(data)
				}
				return `<img src="` + src + `" alt="` + alt + `"` + size + ` />`
			}
		}
		return `<em>[` + esc(in.t(wPictureGone)) + `: ` + alt + `]</em>`
	})
}

// readable is a picture as the export formats read it, with its type and its
// name. The bytes decide what it is, not the file's name: a BMP or WebP picture
// becomes a PNG (ok false when it cannot be converted), with .png added to its
// name; a PNG, JPEG or GIF keeps its bytes; anything else is none (ok false).
func readable(data []byte, src string) (picture []byte, ct, name string, ok bool) {
	ct = store.AttachmentType(data)
	if ct == "image/bmp" || ct == "image/webp" {
		out, _, err := store.PNGOf(data)
		if err != nil {
			return nil, "", "", false
		}
		return out, "image/png", src + ".png", true
	}
	return data, ct, src, strings.HasPrefix(ct, "image/")
}

// maxPDFPixels is the largest picture the PDF decodes to check it. It is
// above store.MaxPixels, the limit of a BMP or WebP conversion, so that
// full-page and multi-screen screenshots, which xelatex scales to the page,
// stay in the PDF: 2880 by 20000 pixels is under it. One picture is
// decoded at a time; at this size it holds about 256 MB at a screenshot's
// four bytes a pixel, twice that at a 16-bit PNG's eight.
const maxPDFPixels = 64 << 20

// decodes reports a whole, readable PNG, JPEG or GIF of at most
// maxPDFPixels. Its size is read from its header first: a file of a few
// kilobytes can claim gigabytes of pixels. Pictures are decoded one at a
// time, in the slot of store.PNGOf's conversions.
func decodes(data []byte) bool {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 || int64(cfg.Width)*int64(cfg.Height) > maxPDFPixels {
		return false
	}
	release := store.DecodeSlot()
	defer release()
	_, _, err = image.Decode(bytes.NewReader(data))
	return err == nil
}

// xmlChars drops the controls but tab and line breaks, and U+FFFE and U+FFFF,
// which pasted terminal output carries. XML 1.0 forbids most of them:
// Confluence refuses a storage body that holds one, and LaTeX stops at it.
func xmlChars(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\t' && r != '\n' && r != '\r' || r == 0xFFFE || r == 0xFFFF {
			return -1
		}
		return r
	}, s)
}

func esc(s string) string {
	return strings.ReplaceAll(html.EscapeString(strings.TrimSpace(s)), "\n", "<br />")
}

// reportHTML renders a report-level section's Markdown ("" when blank), with
// the pictures in gives for the report sections.
func reportHTML(body string, in Input, confluenceMacros bool) string {
	body = strings.Trim(body, "\n")
	if strings.TrimSpace(body) == "" {
		return ""
	}
	var buf bytes.Buffer
	md.Convert([]byte(body), &buf)
	out := images(buf.String(), nil, in)
	if confluenceMacros {
		out = macros(out)
	}
	return out
}

// XHTML renders the report body, its findings numbered as the report's;
// confluenceMacros turns code blocks into Confluence code macros (push mode).
func XHTML(in Input, confluenceMacros bool) string {
	var b strings.Builder
	for _, rt := range in.Report {
		if rt.Appendix { // after the findings
			continue
		}
		if out := reportHTML(rt.Body, in, confluenceMacros); out != "" {
			fmt.Fprintf(&b, "<h1>%s</h1>\n%s\n", esc(rt.Name), out)
		}
	}
	b.WriteString(in.scopeLists("h1"))
	if len(in.Findings) == 0 {
		b.WriteString("<h1>" + esc(in.t(wFindings)) + "</h1>\n" + in.noFindings())
	}
	for i, f := range in.ordered() {
		name := strconv.Itoa(i + 1)
		if in.keepID {
			name = f.Meta.ID
		}
		fmt.Fprintf(&b, "<h1>%s %s</h1>\n<table><tbody>\n", esc(name), esc(f.Meta.Title))
		for _, r := range summary(f, in.Cfg, in.Brand.Words) {
			fmt.Fprintf(&b, "<tr><th>%s</th><td>%s</td></tr>\n", esc(r.Label), r.html())
		}
		b.WriteString("</tbody></table>\n")
		if rs := reasons(f, in.Cfg, in.Brand.Words); len(rs) > 0 {
			fmt.Fprintf(&b, "<p><strong>%s</strong></p>\n<table><tbody>\n<tr><th>%s</th><th>%s</th><th>%s</th></tr>\n", esc(in.t(wExplanation)), esc(in.t(wMetric)), esc(in.t(wValue)), esc(in.t(wWhy)))
			for _, r := range rs {
				fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td></tr>\n", esc(r[0]), esc(r[1]), esc(r[2]))
			}
			b.WriteString("</tbody></table>\n")
		}
		writeSections(&b, f, in, confluenceMacros)
	}
	if in.covered() {
		b.WriteString("<h1>" + esc(in.t(wCoverage)) + "</h1>\n" + in.coverageBody(false))
	}
	for _, a := range in.appendices(confluenceMacros) {
		fmt.Fprintf(&b, "<h1>%s</h1>\n%s\n", esc(a.heading()), a.HTML)
	}
	return b.String()
}

// sectionsOf is a finding's sections in report order: the configured
// sections in the configuration's order, then the ones it does not name in
// the file's order. A file may have them in any order (one written by hand),
// and a name twice (an old one): those stay together, in the file's order.
func sectionsOf(f *finding.Finding, in Input) []finding.Section {
	out := make([]finding.Section, 0, len(f.Sections))
	for _, name := range in.Cfg.Sections {
		for _, s := range f.Sections {
			if s.Name == name {
				out = append(out, s)
			}
		}
	}
	for _, s := range f.Sections {
		if !slices.Contains(in.Cfg.Sections, s.Name) {
			out = append(out, s)
		}
	}
	return out
}

// writeSections renders the finding's non-empty sections, each under an h2,
// in report order (sectionsOf).
func writeSections(b *strings.Builder, f *finding.Finding, in Input, confluenceMacros bool) {
	for _, s := range sectionsOf(f, in) {
		body := strings.Trim(s.Body, "\n")
		if strings.TrimSpace(body) == "" {
			continue
		}
		var buf bytes.Buffer
		md.Convert([]byte(body), &buf)
		out := images(buf.String(), f, in)
		if confluenceMacros {
			out = macros(out)
		}
		fmt.Fprintf(b, "<h2>%s</h2>\n%s\n", esc(s.Name), out)
	}
}

// pageTitle is the title of the Confluence page of in: the finding's own, or
// that of the engagement's findings.
func (in Input) pageTitle() string {
	if len(in.Findings) == 1 {
		return in.Findings[0].Meta.ID + " " + in.Findings[0].Meta.Title + " — " + in.Engagement.Name
	}
	return in.Engagement.Name + " — " + in.t(wPageFindings)
}

func (r *Runner) confluence(ctx context.Context, e Exporter, in Input) (Result, error) {
	if in.BrandErr != nil { // the page is in the brand's language
		return Result{}, in.BrandErr
	}
	c := e.Confluence
	file := c == nil || c.BaseURL == ""
	if file || len(in.Findings) > 1 { // a finding's own page has none of the parts
		if err := in.Unread(); err != nil {
			return Result{}, err
		}
	}
	if file {
		return Result{Filename: in.Engagement.ID + ".html", ContentType: "text/html; charset=utf-8", Data: []byte(in.textDocument())}, nil
	}
	if err := httpsOnly(c.BaseURL, "confluence"); err != nil {
		return Result{}, err
	}
	l, err := r.login(in, "confluence", c.BaseURL, c.UserEnv, c.TokenEnv)
	if err != nil {
		return Result{}, err
	}
	title := in.pageTitle()
	in.Withdrawn = nil         // a page is of its findings alone
	if len(in.Findings) == 1 { // one finding is one page of its own
		in.Report, in.Scope, in.Coverage, in.keepID = nil, store.Scope{}, store.Coverage{}, true
	}
	// the pictures become attachments of the page, shown where
	// they stand (Confluence may not show data URIs); names as the HTML ZIP's
	var pics []pagePic
	names := pictureNames{}
	in.attach = func(f *finding.Finding, rel, ct string, data []byte) string {
		name, fresh := names.give(pictureName(f, rel), data)
		if fresh {
			pics = append(pics, pagePic{name, ct, data})
		}
		return name
	}
	storage := xmlChars(XHTML(in, true))
	api := r.confluenceAPI(c, l)
	// the page these findings became before (one finding: its own page;
	// several: the page under PageKey), read for its current version. With
	// none remembered, one that is gone or one in another space, a new page
	// is made: a page is never taken by its title, which another engagement
	// of the same name, or a person, may have used.
	var cur *confPage
	key := PageKey
	if len(in.Findings) == 1 {
		key = in.Findings[0].Meta.ID
	}
	if k, ok := in.Known[key]; ok && k.ID != "" {
		if cur, err = api.page(ctx, k.ID); err != nil {
			return Result{}, err
		}
	}
	items := func(action string) (out []Item) {
		for _, f := range in.ordered() {
			out = append(out, Item{ID: f.Meta.ID, URL: cur.URL, Remote: Remote{ID: cur.ID, Version: cur.Version}, Action: action})
		}
		return out
	}
	action := "updated"
	// half goes back with the error of a push that fails after it made its
	// page: the page is there, and the caller remembers it so the next push
	// fills it (a second page of the title is refused)
	var half Result
	var had []confFile // what an existing page holds
	if cur == nil {
		action = "created"
		first := storage
		if len(pics) > 0 { // attachments need the page: made empty first
			first = "<p />"
		}
		p, err := api.create(ctx, title, first)
		if err != nil {
			return Result{}, newPageErr(err)
		}
		if p.ID == "" {
			return Result{}, errors.New("confluence push failed: the new page has no id")
		}
		p.Version = max(p.Version, 1)
		cur = &p
		if len(pics) == 0 {
			return Result{Pushed: true, URL: cur.URL, Items: items(action)}, nil
		}
		half.Items = items(action)
	} else if had, err = api.files(ctx, cur.ID); err != nil {
		return Result{}, err
	}
	for _, pic := range pics { // then the pictures, then the body that shows them
		var old confFile
		if i := slices.IndexFunc(had, func(f confFile) bool { return f.Title == pic.name }); i >= 0 {
			old = had[i]
		}
		if old.Comment == pic.sum() { // these bytes are there already
			continue
		}
		if err := api.upload(ctx, cur.ID, pic, old); err != nil {
			return half, err
		}
	}
	p, err := api.update(ctx, cur.ID, cur.Version+1, title, storage)
	if err != nil {
		return half, err
	}
	cur = &confPage{ID: cmp.Or(p.ID, cur.ID), Version: cmp.Or(p.Version, cur.Version+1), URL: cmp.Or(p.URL, cur.URL)}
	// last the pictures a push left that the body no longer shows: a current
	// attachment stays downloadable to anyone who can view the page
	for _, f := range had {
		if f.ID != "" && strings.HasPrefix(f.Comment, "sha256:") && !slices.ContainsFunc(pics, func(p pagePic) bool { return p.name == f.Title }) {
			if err := api.remove(ctx, f); err != nil && !notFound(err) {
				return Result{}, err
			}
		}
	}
	return Result{Pushed: true, URL: cur.URL, Items: items(action)}, nil
}

// newPageErr is the refusal of a new page with why one was being made:
// Confluence takes one page of a title in a space, and answers 400 when the
// title is taken.
func newPageErr(err error) error {
	var se *statusError
	if errors.As(err, &se) && se.code == http.StatusBadRequest {
		return &statusError{code: se.code, msg: se.msg + " (no page is remembered for this destination, so a new one is made; if the space has a page of this title, rename or remove it)"}
	}
	return err
}

// fileSafe keeps a finding ID to the characters of a file name.
func fileSafe(id string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' {
			return r
		}
		return '_'
	}, id)
}
