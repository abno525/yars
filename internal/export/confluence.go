package export

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	ghtml "github.com/yuin/goldmark/renderer/html"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"
)

type httpDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// md renders untrusted finding Markdown: raw HTML is omitted (no script,
// no Confluence macro injection), output is XHTML for the storage format.
// A body's headings sit below the finding's title and its section's.
var md = goldmark.New(goldmark.WithExtensions(extension.GFM), goldmark.WithRendererOptions(ghtml.WithXHTML()),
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
var imageTypes = map[string]string{".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp", ".bmp": "image/bmp"}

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
// BMP or WebP picture (an upload is stored as PNG; a push or an earlier
// version may have left one) goes out as a PNG, named with .png added.
// Evidence with a picture's name is removed too: what is read is its pointer,
// not a picture. Links to attachments become names (linkNames) before the
// pictures' bytes make the text large.
func images(x string, f *finding.Finding, in Input) string {
	return imgTag.ReplaceAllStringFunc(linkNames(x), func(m string) string {
		sub := imgTag.FindStringSubmatch(m)
		src, alt := html.UnescapeString(sub[1]), sub[2]
		ct := imageTypes[strings.ToLower(path.Ext(src))]
		if attachmentRef.MatchString(src) && ct != "" {
			data, ok := in.picture(f, src)
			if _, pointer, err := store.ParsePointer(data); pointer || err != nil {
				ok = false
			}
			if ok {
				data, ct, src, ok = readable(data, ct, src)
			}
			if ok && (!in.strictImages && !in.preview || decodes(data)) {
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

// readable is a picture as the export formats read it. The bytes decide its
// type, not the file's name: a BMP or WebP picture becomes a PNG (ok false
// when it cannot be converted), with .png added to its name; a PNG, JPEG or
// GIF keeps its bytes and gets its own type; anything else keeps ct.
func readable(data []byte, ct, src string) ([]byte, string, string, bool) {
	switch t := store.AttachmentType(data); {
	case t == "image/bmp" || t == "image/webp":
		out, _, err := store.PNGOf(data)
		if err != nil {
			return nil, "", "", false
		}
		return out, "image/png", src + ".png", true
	case strings.HasPrefix(t, "image/"):
		ct = t
	}
	return data, ct, src, true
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
	for _, a := range in.appendices(confluenceMacros) {
		fmt.Fprintf(&b, "<h1>%s</h1>\n%s\n", esc(a.heading()), a.HTML)
	}
	return b.String()
}

// sectionsOf is a finding's sections in report order: the configured
// sections in the configuration's order, then the ones it does not name in
// the file's order. A file may have them in any order (a push), and a name
// twice (an old file): those stay together, in the file's order.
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
	if c == nil || c.BaseURL == "" {
		return Result{Filename: in.Engagement.ID + ".html", ContentType: "text/html; charset=utf-8", Data: []byte(in.textDocument())}, nil
	}
	if err := httpsOnly(c.BaseURL, "confluence"); err != nil {
		return Result{}, err
	}
	user, token, err := r.login(in, "confluence", c.UserEnv, c.TokenEnv)
	if err != nil {
		return Result{}, err
	}
	base := strings.TrimRight(c.BaseURL, "/") + "/rest/api/content"
	title := in.pageTitle()
	in.Withdrawn = nil         // a page is of its findings alone
	if len(in.Findings) == 1 { // one finding is one page of its own
		in.Report, in.Scope, in.keepID = nil, store.Scope{}, true
	}
	call := func(method, url string, body []byte) ([]byte, error) {
		return r.call(ctx, "confluence push", user, token, method, url, body)
	}
	// the pictures become attachments of the page, shown where
	// they stand (Confluence may not show data URIs); names as the HTML ZIP's
	var pics []pagePic
	used := map[string]bool{}
	in.attach = func(f *finding.Finding, rel, ct string, data []byte) string {
		name := pictureName(f, rel)
		if !used[name] {
			used[name] = true
			pics = append(pics, pagePic{name, ct, data})
		}
		return name
	}
	page := func(storage string) map[string]any {
		p := map[string]any{
			"type":  "page",
			"title": title,
			"space": map[string]string{"key": c.Space},
			"body":  map[string]any{"storage": map[string]string{"value": storage, "representation": "storage"}},
		}
		if c.ParentID != "" {
			p["ancestors"] = []map[string]string{{"id": c.ParentID}}
		}
		return p
	}
	payload := page(xmlChars(XHTML(in, true)))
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
		data, err := call("GET", base+"/"+url.PathEscape(k.ID)+"?expand=version,space", nil)
		switch {
		case err == nil:
			var p confPage
			if json.Unmarshal(data, &p) == nil && p.ID != "" && (p.Space.Key == "" || p.Space.Key == c.Space) {
				cur = &p
			}
		case !notFound(err): // gone: made again
			return Result{}, err
		}
	}
	created := cur == nil
	// half goes back with the error of a push that fails after it made its
	// page: the page is there, and the caller remembers it so the next push
	// fills it (a second page of the title is refused)
	var half Result
	if created && len(pics) > 0 { // attachments need the page: made empty first
		body, _ := json.Marshal(page(""))
		data, err := call("POST", base, body)
		if err != nil {
			return Result{}, newPageErr(err)
		}
		var p confPage
		json.Unmarshal(data, &p)
		if p.ID == "" {
			return Result{}, errors.New("confluence push failed: the new page has no id")
		}
		cur = &p
		cur.Version.Number = max(cur.Version.Number, 1)
		for _, f := range in.ordered() {
			half.Items = append(half.Items, Item{ID: f.Meta.ID, Remote: Remote{ID: cur.ID, Version: cur.Version.Number}, Action: "created"})
		}
	}
	// what an existing page holds: unchanged pictures are not sent again
	var had []confAttachment
	if !created {
		had, err = r.pageAttachments(ctx, user, token, base+"/"+url.PathEscape(cur.ID)+"/child/attachment")
		if err != nil {
			return Result{}, err
		}
	}
	for _, pic := range pics { // then the pictures, then the body that shows them
		if err := r.putAttachment(ctx, user, token, base+"/"+url.PathEscape(cur.ID)+"/child/attachment", pic, had); err != nil {
			return half, err
		}
	}
	method, target, action, version := "POST", base, "created", 1
	if cur != nil {
		method, target, version = "PUT", base+"/"+url.PathEscape(cur.ID), cur.Version.Number+1
		if !created {
			action = "updated"
		}
		payload["id"] = cur.ID
		payload["version"] = map[string]int{"number": version}
	}
	body, _ := json.Marshal(payload)
	data, err := call(method, target, body)
	if err != nil {
		if method == "POST" {
			err = newPageErr(err)
		}
		return half, err
	}
	// last the pictures a push left that the body no longer shows: a current
	// attachment stays downloadable to anyone who can view the page
	for _, a := range had {
		if a.ID != "" && strings.HasPrefix(a.comment(), "sha256:") && !used[a.Title] {
			_, err := r.call(ctx, "confluence delete of "+a.Title, user, token, "DELETE", base+"/"+url.PathEscape(a.ID), nil)
			if err != nil && !notFound(err) {
				return Result{}, err
			}
		}
	}
	var out struct {
		confPage
		Links struct{ Base, Webui string } `json:"_links"`
	}
	json.Unmarshal(data, &out)
	rm := Remote{ID: out.ID, Version: out.Version.Number}
	if rm.ID == "" && cur != nil {
		rm.ID = cur.ID
	}
	if rm.Version == 0 {
		rm.Version = version
	}
	res := Result{Pushed: true, URL: out.Links.Base + out.Links.Webui}
	for _, f := range in.ordered() {
		res.Items = append(res.Items, Item{ID: f.Meta.ID, URL: res.URL, Remote: rm, Action: action})
	}
	return res, nil
}

// newPageErr is the refusal of a new page with why one was being made:
// Confluence takes one page of a title in a space, and answers 400 when the
// title is taken.
func newPageErr(err error) error {
	var se *statusError
	if errors.As(err, &se) && se.code == http.StatusBadRequest {
		return &statusError{se.code, se.msg + " (no page is remembered for this destination, so a new one is made; if the space has a page of this title, rename or remove it)"}
	}
	return err
}

// confPage is a Confluence page as the content API returns it.
type confPage struct {
	ID      string
	Version struct{ Number int }
	Space   struct{ Key string }
}

// pagePic is a picture as an attachment of the page.
type pagePic struct {
	name, ct string
	data     []byte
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

// confAttachment is an attachment of a page as the content API lists it.
type confAttachment struct {
	ID, Title            string
	Metadata, Extensions struct{ Comment string }
}

// comment is in metadata or in extensions, by Confluence version.
func (a confAttachment) comment() string {
	return cmp.Or(a.Metadata.Comment, a.Extensions.Comment)
}

// pageAttachments lists the page's attachments (target), following the
// list's next link: a server may give fewer than asked for.
func (r *Runner) pageAttachments(ctx context.Context, user, token, target string) ([]confAttachment, error) {
	var all []confAttachment
	for {
		q := url.Values{"start": {strconv.Itoa(len(all))}, "limit": {"200"}}
		data, err := r.call(ctx, "confluence attachment list", user, token, "GET", target+"?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		var got struct {
			Results []confAttachment
			Links   struct{ Next string } `json:"_links"`
		}
		json.Unmarshal(data, &got)
		all = append(all, got.Results...)
		if got.Links.Next == "" || len(got.Results) == 0 {
			return all, nil
		}
	}
}

// putAttachment uploads pic to the page's attachments (target): a new one,
// or a new version of the one with its name. It skips the upload when the
// page had these bytes already, by the sha256 every upload leaves in the
// attachment's comment.
func (r *Runner) putAttachment(ctx context.Context, user, token, target string, pic pagePic, had []confAttachment) error {
	h := sha256.Sum256(pic.data)
	comment := "sha256:" + hex.EncodeToString(h[:])
	for _, a := range had {
		if a.Title == pic.name && a.comment() == comment {
			return nil
		}
	}
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, _ := mw.CreatePart(textproto.MIMEHeader{
		"Content-Disposition": {`form-data; name="file"; filename="` + pic.name + `"`},
		"Content-Type":        {pic.ct},
	})
	part.Write(pic.data)
	mw.WriteField("comment", comment)
	mw.WriteField("minorEdit", "true") // no mail to the page's watchers
	mw.Close()
	req, err := http.NewRequestWithContext(ctx, "PUT", target, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-Atlassian-Token", "no-check") // uploads are refused without it
	_, err = r.send(req, "confluence upload of "+pic.name, user, token)
	return err
}

// httpsOnly refuses a service address that isn't https (plain http only to
// this machine, for tests and tunnels).
func httpsOnly(base, service string) error {
	u, err := url.Parse(base)
	local := err == nil && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1")
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && local)) {
		return errors.New(service + " base_url must use https")
	}
	return nil
}

// login is the sender's own key when the input has one, otherwise the
// server's from the environment.
func (r *Runner) login(in Input, service, userEnv, tokenEnv string) (string, string, error) {
	if in.Creds != nil {
		if in.Creds.User == "" || in.Creds.Token == "" {
			return "", "", errors.New(service + " personal key incomplete")
		}
		return in.Creds.User, in.Creds.Token, nil
	}
	user, token := r.Getenv(userEnv), r.Getenv(tokenEnv)
	if user == "" || token == "" {
		return "", "", fmt.Errorf("%s credentials missing: set %s and %s on the server", service, userEnv, tokenEnv)
	}
	return user, token, nil
}

// call sends one JSON request with Basic auth. Error messages from the
// service never carry the credentials.
func (r *Runner) call(ctx context.Context, what, user, token, method, url string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return r.send(req, what, user, token)
}

// send sends req with Basic auth and reads the JSON answer, as call.
func (r *Runner) send(req *http.Request, what, user, token string) ([]byte, error) {
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(user, token)
	resp, err := r.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s failed: %v", what, errors.Unwrap(err))
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Message       string
			ErrorMessages []string
			Errors        map[string]string
		}
		json.Unmarshal(data, &e)
		parts := append([]string{e.Message}, e.ErrorMessages...)
		for k, v := range e.Errors {
			parts = append(parts, k+": "+v)
		}
		msg := strings.TrimSpace(strings.Join(slices.DeleteFunc(parts, func(s string) bool { return s == "" }), "; "))
		for _, secret := range []string{token, user} { // never echo credentials
			if secret != "" {
				msg = strings.ReplaceAll(msg, secret, "***")
			}
		}
		if len(msg) > 300 {
			msg = msg[:300] + "…"
		}
		return nil, &statusError{resp.StatusCode, fmt.Sprintf("%s failed: HTTP %d %s", what, resp.StatusCode, msg)}
	}
	return data, nil
}

// statusError is a service's answer outside 2xx.
type statusError struct {
	code int
	msg  string
}

func (e *statusError) Error() string { return e.msg }

// notFound reports a 404 answer: the page or issue is gone.
func notFound(err error) bool {
	var se *statusError
	return errors.As(err, &se) && se.code == http.StatusNotFound
}
