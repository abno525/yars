package export

import (
	"archive/zip"
	"bytes"
	"cmp"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

// SevStyle is a severity's colours in reports (hex, no #).
type SevStyle struct{ BG, FG string }

var sevStyles = map[string]SevStyle{
	"critical": {"7A1010", "FFFFFF"}, "high": {"C4520F", "FFFFFF"}, "medium": {"F6C343", "0F172A"},
	"low": {"9CC3E6", "0F172A"}, "info": {"A3AFC2", "0F172A"},
}

// StyleOf is the report colours of a severity (grey when unknown).
func StyleOf(sev string) SevStyle {
	if s, ok := sevStyles[sev]; ok {
		return s
	}
	return SevStyle{"A3AFC2", "0F172A"}
}

func attr(s string) string { return html.EscapeString(s) }

// sevOf is a finding's severity as the report shows it.
func sevOf(f *finding.Finding) string { return store.SeverityOf(f.Meta) }

// severity is a severity in the language of the report.
func (in Input) severity(sev string) string { return in.Brand.Words.severity(sev) }

// sevTag is a severity tag the theme colours (Lua filter, preview CSS): its
// class and its colours go by the severity, whatever it is called.
func (in Input) sevTag(sev string) string {
	st := StyleOf(sev)
	return `<span class="rp-sev tag sev-` + attr(sev) + `" data-bg="` + st.BG + `" data-fg="` + st.FG + `">` + esc(in.severity(sev)) + `</span>`
}

// risk is the engagement's overall risk as a report prints it: a configured
// severity, "" when none is set or its value is no severity. A person set it;
// it is not worked out from the findings.
func (in Input) risk() string {
	if r := string(in.Engagement.Risk); slices.Contains(in.Cfg.Severities, r) {
		return r
	}
	return ""
}

// riskLine is the overall risk on the cover and in the summary, "" without one.
// The filters of the PDF and of Word find it by the classes of its spans: pandoc
// keeps none of a paragraph.
func riskLine(in Input) string {
	r := in.risk()
	if r == "" {
		return ""
	}
	return `<p class="rp-risk"><span class="rp-risklabel">` + esc(in.t(wRisk)) + `</span> ` + in.sevTag(r) + "</p>\n"
}

// Count is how many findings of the report have a severity.
type Count struct {
	Severity string
	N        int
}

// Counts are the report's findings by severity in config order (unknown
// severities last), zeros included.
func (in Input) Counts() []Count {
	var out []Count
	idx := map[string]int{}
	for _, s := range in.Cfg.Severities {
		idx[s] = len(out)
		out = append(out, Count{Severity: s})
	}
	for _, f := range in.Findings {
		s := sevOf(f)
		if s == "" {
			continue
		}
		i, ok := idx[s]
		if !ok {
			i, idx[s] = len(out), len(out)
			out = append(out, Count{Severity: s})
		}
		out[i].N++
	}
	return out
}

// period is the testing dates ("" when unknown).
func (in Input) period() string {
	e := in.Engagement
	return strings.Trim(in.Brand.date(e.Start)+" – "+in.Brand.date(e.End), " –")
}

// testers are the findings' authors, co-authors and finders, each once, sorted.
func (in Input) testers() []string {
	var out []string
	for _, f := range in.Findings {
		out = append(out, f.Meta.Authors()...)
		if f.Meta.Retest == nil { // who found a copied one tested its source
			out = append(out, f.Meta.FinderNames()...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// testersLine is the Testers line of the cover, "" when nobody is known.
func (in Input) testersLine() string {
	if in.Testers != "" {
		return in.Testers
	}
	return strings.Join(in.testers(), ", ")
}

// Report is the report as HTML in the theme's structure: cover, executive
// summary, scope and overview, then each finding with its head (its number in
// this report, 1 to N; severity colour, CVSS), details and sections, then the
// test coverage and the appendices. A mark (rp-newpage) starts a page: the
// chapter of the findings, with the first of them, each later finding, the test
// coverage and each appendix. When the brand has no page per finding, another
// mark (rp-gap) stands before the later ones. The PDF and the Word report are
// made from it (their Lua filters turn the marked parts into LaTeX and OpenXML),
// and Preview shows its parts as pages. Every value is escaped, and so is raw
// HTML in a finding's Markdown.
func Report(in Input) string {
	const newPage, gap = `<div class="rp-newpage"></div>` + "\n", `<div class="rp-gap"></div>` + "\n"
	var b strings.Builder
	in.cover(&b, false)
	in.front(&b)
	list := in.ordered()
	if len(list) == 0 {
		in.findingsHead(&b)
	}
	for i, f := range list {
		if i == 0 || in.Brand.OwnPages() {
			b.WriteString(newPage)
		} else {
			b.WriteString(gap)
		}
		if i == 0 {
			in.findingsHead(&b)
		}
		in.finding(&b, i+1, f)
	}
	if in.covered() {
		b.WriteString(newPage)
		in.coverageChapter(&b)
	}
	for _, a := range in.appendices(false) {
		b.WriteString(newPage)
		a.write(&b)
	}
	return b.String()
}

// cover is the report's first page. Its bar is written for the filters, or,
// for the preview, as the PDF draws it.
func (in Input) cover(b *strings.Builder, preview bool) {
	kicker := in.t(wPentest)
	if in.Engagement.Type == "retest" {
		kicker = in.t(wRetest)
	}
	if in.Issue != nil {
		kicker += " · " + in.t(wVersion) + " " + in.Issue.Version
		if in.Issue.Status != store.IssueFinal {
			kicker += " " + in.Brand.Words.status(in.Issue.Status)
		}
	}
	b.WriteString(`<div class="rp-cover">` + "\n")
	fmt.Fprintf(b, `<p><span class="rp-brand">%s</span> <span class="rp-kicker">%s</span> <span class="rp-title">%s</span> <span class="rp-sub">%s</span>%s</p>`+"\n",
		esc(in.Brand.title()), esc(kicker), esc(in.Engagement.Name), esc(in.subtitle()), brandMarks(in))
	b.WriteString(riskLine(in) + `<p class="rp-bar">`)
	counts, total := in.Counts(), in.total()
	counts = slices.DeleteFunc(counts, func(c Count) bool { return c.N == 0 })
	width := func(c Count) float64 { return 110 * float64(c.N) / float64(total) } // mm
	if preview && len(counts) > 0 {
		// its viewBox is the text's width, so a unit in it is a millimetre
		b.WriteString(`<svg viewBox="0 0 162 3.5" aria-hidden="true">`)
		x := 0.0
		for _, c := range counts {
			fmt.Fprintf(b, `<rect x="%.1f" width="%.1f" height="3.5" fill="#%s" />`, x, width(c), StyleOf(c.Severity).BG)
			x += width(c) + 0.6
		}
		b.WriteString(`</svg>`)
	}
	for _, c := range counts {
		if preview {
			fmt.Fprintf(b, `<span>%d %s</span> `, c.N, esc(in.severity(c.Severity)))
			continue
		}
		fmt.Fprintf(b, `<span class="rp-seg seg-%s" data-color="%s" data-w="%.1f">%d %s</span> `, attr(c.Severity), StyleOf(c.Severity).BG, width(c), c.N, esc(in.severity(c.Severity)))
	}
	b.WriteString("</p>\n")
	b.WriteString(`<p class="rp-meta">`)
	for _, m := range []struct {
		k Word
		v string
	}{{wTesting, in.period()}, {wDate, in.Brand.date(time.Now().Format(time.DateOnly))}, {wTesters, in.testersLine()}, {wClient, in.Engagement.Client}} {
		if m.v == "" {
			m.v = "—"
		}
		fmt.Fprintf(b, `<span class="rp-m" data-k="%s">%s</span> `, attr(in.t(m.k)), esc(m.v))
	}
	b.WriteString("</p>\n</div>\n")
}

// total is how many findings the summary counts, those with a severity:
// one without is in the body, not in the totals. No draft gets here: a
// destination takes complete and reported findings only.
func (in Input) total() int {
	n := 0
	for _, c := range in.Counts() {
		n += c.N
	}
	return n
}

// front is what stands before the findings: the document control of an issued
// report and the first two chapters. The findings' own is findingsHead.
func (in Input) front(b *strings.Builder) {
	// without a number, so the chapters have the same ones in every report
	if in.Issue != nil {
		b.WriteString(`<h1 id="rp-control" class="unnumbered">` + esc(in.t(wControl)) + "</h1>\n" + controlTable(in.Issue.Rows, in.Brand))
	}
	chapters := in.Chapters()

	// an empty summary leaves the chapter with its counts alone
	chapters[0].write(b)
	sum := in.summaryAt()
	if sum >= 0 {
		if out := reportHTML(in.Report[sum].Body, in, false); out != "" {
			b.WriteString(out + "\n")
		}
	}
	b.WriteString(riskLine(in) + `<table class="rp-counts"><thead><tr>`)
	counts := in.Counts()
	for _, c := range counts {
		b.WriteString("<th>" + in.sevTag(c.Severity) + "</th>")
	}
	b.WriteString("</tr></thead><tbody><tr>")
	for _, c := range counts {
		fmt.Fprintf(b, `<td class="num">%d</td>`, c.N)
	}
	b.WriteString("</tr></tbody></table>\n")

	chapters[1].write(b)
	// the other report sections (scope, methodology, …) open this chapter
	for i, rt := range in.Report {
		if i == sum || rt.Appendix { // printed elsewhere: its pictures are read once
			continue
		}
		if out := reportHTML(rt.Body, in, false); out != "" {
			fmt.Fprintf(b, "<h2>%s</h2>\n%s\n", esc(rt.Name), out)
		}
	}
	b.WriteString(in.scopeLists("h2"))
	b.WriteString(`<table class="rp-kv"><tbody>` + "\n")
	kind := in.Brand.Words.or(Word("type."+in.Engagement.Type), in.Engagement.Type)
	for _, r := range []struct {
		k Word
		v string
	}{{wFactEng, in.Engagement.Name}, {wFactClient, in.Engagement.Client}, {wFactType, kind}, {wFactTesting, in.period()}, {wFactCount, fmt.Sprint(in.total())}} {
		if strings.TrimSpace(r.v) != "" {
			fmt.Fprintf(b, "<tr><th>%s</th><td>%s</td></tr>\n", esc(in.t(r.k)), esc(r.v))
		}
	}
	b.WriteString("</tbody></table>\n")
	if len(in.Findings) > 0 {
		in.overview(b)
	}
}

// overview is the table of the findings, one row for each.
func (in Input) overview(b *strings.Builder) {
	loc := ""
	if len(in.Cfg.DetailsRows) > 0 {
		loc = in.Cfg.DetailsRows[0]
	}
	fmt.Fprintf(b, `<table class="rp-overview"><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>CVSS</th>`, esc(in.t(wOvNumber)), esc(in.t(wOvFinding)), esc(in.t(wOvSeverity)))
	if loc != "" {
		b.WriteString("<th>" + esc(loc) + "</th>")
	}
	retest := in.Engagement.Type == "retest"
	if retest {
		b.WriteString("<th>" + esc(in.t(wOvResult)) + "</th>")
	}
	b.WriteString("</tr></thead><tbody>\n")
	for i, f := range in.ordered() {
		m := f.Meta
		fmt.Fprintf(b, `<tr><td class="fid">%d</td><td>%s</td><td>%s</td><td class="num">%s</td>`, i+1, esc(m.Title), in.sevTag(sevOf(f)), esc(scoreOf(f)))
		if loc != "" {
			b.WriteString("<td>" + esc(m.Details[loc]) + "</td>")
		}
		if retest {
			result := in.t(wOvNew) // found in the retest, not copied into it
			if m.Retest != nil {
				result = in.Brand.Words.result(m)
			}
			b.WriteString("<td>" + esc(result) + "</td>")
		}
		b.WriteString("</tr>\n")
	}
	b.WriteString("</tbody></table>\n")
}

// findingsHead is the heading of the findings' chapter, and all of the chapter
// in a report without any.
func (in Input) findingsHead(b *strings.Builder) {
	in.Chapters()[2].write(b)
	if len(in.Findings) == 0 {
		b.WriteString(in.noFindings())
	}
}

// noFindings is what a report without a finding says of it.
func (in Input) noFindings() string { return "<p>" + esc(in.t(wNone)) + "</p>\n" }

// finding is one finding, the report's number n: its head, its details, what
// explains its CVSS and its sections. Links lead to it by its ID.
func (in Input) finding(b *strings.Builder, n int, f *finding.Finding) {
	m := f.Meta
	sev := sevOf(f)
	st := StyleOf(sev)
	vec := ""
	if v, err := cvss.Parse(m.CVSS); err == nil {
		vec = v.String()
	}
	fmt.Fprintf(b, `<div class="rp-fhead sevbar-%s" id="rp-%s" data-bg="%s" data-fg="%s" data-sev="%s">`+"\n", attr(sev), attr(m.ID), st.BG, st.FG, attr(in.severity(sev)))
	fmt.Fprintf(b, `<p><span class="rp-fid">%d</span> <span class="rp-ftitle">%s</span> %s <span class="rp-vec">%s</span> <span class="rp-score">%s</span></p>`+"\n</div>\n",
		n, esc(m.Title), in.sevTag(sev), esc(vec), esc(scoreOf(f)))
	details := ""
	for _, r := range summary(f, in.Cfg, in.Brand.Words) {
		if r.Key != wSeverity && r.Key != wCVSS { // both are in the head
			details += fmt.Sprintf("<tr><th>%s</th><td>%s</td></tr>\n", esc(r.Label), r.html())
		}
	}
	if details != "" {
		b.WriteString(`<table class="rp-details"><tbody>` + "\n" + details + "</tbody></table>\n")
	}
	if rs := reasons(f, in.Cfg, in.Brand.Words); len(rs) > 0 {
		fmt.Fprintf(b, `<table class="rp-reasons"><thead><tr><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>`+"\n", esc(in.t(wMetric)), esc(in.t(wValue)), esc(in.t(wWhy)))
		for _, r := range rs {
			fmt.Fprintf(b, "<tr><td>%s</td><td>%s</td><td>%s</td></tr>\n", esc(r[0]), esc(r[1]), esc(r[2]))
		}
		b.WriteString("</tbody></table>\n")
	}
	writeSections(b, f, in, false)
}

// ControlTable is the document control table as the website shows it: in
// English.
func ControlTable(rows []IssueRow) string { return controlTable(rows, Brand{}) }

// controlTable is the document control table as HTML, in the brand's words and
// with its dates. The widths of its columns are for the web; in the PDF the
// filter gives it those of its text, as it does for every table.
func controlTable(rows []IssueRow, brand Brand) string {
	var b strings.Builder
	b.WriteString(`<table class="rp-control"><colgroup>`)
	for _, w := range []int{10, 10, 14, 16, 50} {
		fmt.Fprintf(&b, `<col width="%d%%" />`, w)
	}
	b.WriteString("</colgroup><thead><tr>")
	for _, k := range []Word{wCtlVersion, wCtlStatus, wCtlDate, wCtlAuthor, wCtlChange} {
		b.WriteString("<th>" + esc(brand.Words.text(k)) + "</th>")
	}
	b.WriteString("</tr></thead><tbody>\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n", esc(r.Version), esc(brand.Words.status(r.Status)), esc(brand.date(r.Date)), esc(r.Author), esc(r.Change))
	}
	b.WriteString("</tbody></table>\n")
	return b.String()
}

// brandMarks is what stands on the cover beside the name: the classification
// and a brand's logo. The PDF gets both as pandoc arguments (brandArgs), and
// its filter passes over the classification here; Word's takes it. The logo is
// left out for both. It has a height for the report in the Full ZIP, which has
// no stylesheet.
func brandMarks(in Input) string {
	out := ""
	if c := in.Brand.class(); c != "" {
		out += ` <span class="rp-class">` + esc(c) + `</span>`
	}
	if in.Brand.ID != "" && in.Brand.Logo != nil && !in.strictImages {
		out += ` <span class="rp-logo"><img alt="` + attr(in.Brand.title()) + `" height="56" src="data:image/png;base64,` + base64.StdEncoding.EncodeToString(in.Brand.Logo) + `"></span>`
	}
	return out
}

// scoreOf is the CVSS base score, "–" without a vector.
func scoreOf(f *finding.Finding) string {
	score, _ := cvss.Text(f.Meta.CVSS)
	return cmp.Or(score, "–")
}

// HTMLZip is the report as a Confluence-importable ZIP: <eng>/index.html
// with the pictures the findings and the report sections show in <eng>/images/.
func HTMLZip(in Input) (Result, error) {
	if in.BrandErr != nil {
		return Result{}, in.BrandErr
	}
	if err := in.Unread(); err != nil {
		return Result{}, err
	}
	type img struct {
		name string
		data []byte
	}
	var imgs []img
	names := pictureNames{}
	in.imageSrc = func(f *finding.Finding, rel, ct string, data []byte) string {
		name := pictureName(f, rel)
		if f != nil { // the ID as it is
			name = f.Meta.ID + "-" + path.Base(rel)
		}
		name, fresh := names.give(name, data)
		if fresh {
			imgs = append(imgs, img{name, data})
		}
		return "images/" + name
	}
	doc := in.textDocument()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name string, data []byte) error {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Now()})
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}
	root := in.Engagement.ID + "/"
	if err := add(root+"index.html", []byte(doc)); err != nil {
		return Result{}, err
	}
	for _, im := range imgs {
		if err := add(root+"images/"+im.name, im.data); err != nil {
			return Result{}, err
		}
	}
	if err := zw.Close(); err != nil {
		return Result{}, err
	}
	return Result{Filename: in.Engagement.ID + "-html.zip", ContentType: "application/zip", Data: buf.Bytes()}, nil
}

// fullZipMax is the most a Full ZIP takes of the repository, in bytes of the
// ZIP. A variable for the tests.
var fullZipMax int64 = maxOutput

// countWriter counts the bytes written through it.
type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// pointed is evidence of the engagement as its repository names it: the name
// it gets in the ZIP, the pointer and the pointer's time.
type pointed struct {
	name string
	p    store.Pointer
	at   time.Time
}

// FullZip writes everything of the engagement to w: its git repository (work
// tree and .git, plain files only, without git's lock files), the workflow
// state and the report as HTML under <eng>/, its evidence under
// <eng>-evidence/<finding>/. That folder is beside the repository, so git does
// not see the evidence in an unpacked one.
//
// lock (nil: none) is held while the repository is read, so the ZIP's pointers
// and its evidence are of one moment. state (nil: none) gives the workflow.yaml
// that takes the place of the repository's, nil to keep that one; it is asked
// once, under the lock. open reads the bytes of a pointer. They can be
// gigabytes: they are copied after the unlock, and no edit waits for them.
// Those open does not find (store.ErrNotFound: purged) are left out.
func FullZip(w io.Writer, in Input, repoDir string, lock func() (unlock func(), err error), state func() ([]byte, error), open func(store.Pointer) (io.ReadCloser, error)) (Result, error) {
	if in.BrandErr != nil {
		return Result{}, in.BrandErr
	}
	if err := in.Unread(); err != nil {
		return Result{}, err
	}
	cw := &countWriter{w: w}
	zw := zip.NewWriter(cw)
	evidence, err := zipRepo(zw, cw, in, repoDir, lock, state)
	if err != nil {
		return Result{}, err
	}
	for _, e := range evidence {
		if err := zipEvidence(zw, e, open); err != nil {
			return Result{}, err
		}
	}
	if err := zw.Close(); err != nil {
		return Result{}, err
	}
	return Result{Filename: in.Engagement.ID + "-full.zip", ContentType: "application/zip"}, nil
}

// zipRepo is FullZip's part under the lock: the repository, the workflow state
// and the report, whose pictures are the repository's. It returns the evidence
// it met.
func zipRepo(zw *zip.Writer, size *countWriter, in Input, repoDir string, lock func() (unlock func(), err error), state func() ([]byte, error)) ([]pointed, error) {
	if lock != nil {
		unlock, err := lock()
		if err != nil {
			return nil, err
		}
		defer unlock()
	}
	var now []byte // the state, when the repository's file is not the one
	if state != nil {
		var err error
		if now, err = state(); err != nil {
			return nil, err
		}
	}
	var evidence []pointed
	root := in.Engagement.ID + "/"
	err := filepath.WalkDir(repoDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(repoDir, p)
		if err != nil || rel == "." {
			return err
		}
		// only plain files: links could point out of the repository
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		// git's lock files: in the copy they would stop every commit
		if rel = filepath.ToSlash(rel); strings.HasPrefix(rel, ".git/") && strings.HasSuffix(rel, ".lock") {
			return nil
		}
		// two files of one name open differently in different programs
		if now != nil && rel == store.StateFileName {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		h, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		h.Name, h.Method = root+rel, zip.Deflate
		w, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		src, err := os.Open(p)
		if err != nil {
			return err
		}
		defer src.Close()
		var head bytes.Buffer
		name := evidenceName(rel)
		if name != "" && info.Size() <= 1<<10 { // a pointer is far smaller
			w = io.MultiWriter(w, &head)
		}
		if _, err := io.Copy(w, src); err != nil {
			return err
		}
		if ptr, ok, _ := store.ParsePointer(head.Bytes()); ok {
			evidence = append(evidence, pointed{in.Engagement.ID + "-evidence/" + name, ptr, info.ModTime()})
		}
		if size.n > fullZipMax {
			return fmt.Errorf("full export larger than %d MB", fullZipMax>>20)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	add := func(name, text string) error {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: root + name, Method: zip.Deflate, Modified: time.Now()})
		if err != nil {
			return err
		}
		_, err = io.WriteString(w, text)
		return err
	}
	if now != nil {
		if err := add(store.StateFileName, string(now)); err != nil {
			return nil, err
		}
	}
	return evidence, add("report.html", in.document(Report(in)))
}

// document is body as an HTML file of its own. Only one that is not in English
// says its language.
func (in Input) document(body string) string {
	lang := ""
	if l := in.Brand.Language; l != "" {
		lang = ` lang="` + attr(l) + `"`
	}
	return "<!DOCTYPE html>\n<html" + lang + "><head><meta charset=\"utf-8\" /><title>" + esc(in.Engagement.Name) + "</title></head><body>\n" + body + "</body></html>\n"
}

// textDocument is the document of the report as plain text (XHTML), under the
// engagement's name.
func (in Input) textDocument() string {
	return in.document("<h1>" + esc(in.Engagement.Name) + "</h1>\n<p>" + esc(in.subtitle()) + "</p>\n" + XHTML(in, false))
}

// evidenceName is where the Full ZIP has the evidence whose pointer is the
// repository's file rel, in <eng>-evidence/: the finding's folder and the
// file's name. It is "" for a file the store does not list as an attachment,
// so each part is a plain name and none leads out of the folder.
func evidenceName(rel string) string {
	seg := strings.SplitN(rel, "/", 3)
	if len(seg) != 3 || seg[0] != "findings" || !store.ValidID(seg[1]) || !attachmentRef.MatchString(seg[2]) {
		return ""
	}
	return seg[1] + "/" + path.Base(seg[2])
}

// zipEvidence copies the bytes e points at into the ZIP, unless they are
// purged.
func zipEvidence(zw *zip.Writer, e pointed, open func(store.Pointer) (io.ReadCloser, error)) error {
	src, err := open(e.p)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	defer src.Close()
	w, err := zw.CreateHeader(&zip.FileHeader{Name: e.name, Method: zip.Deflate, Modified: e.at})
	if err != nil {
		return err
	}
	_, err = io.Copy(w, evidenceReader{src})
	return err
}

// evidenceReader reads evidence. Its errors do not name the file: the path
// holds the hash, and the error is shown on the page and kept in the history.
type evidenceReader struct{ r io.Reader }

func (e evidenceReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err == nil || err == io.EOF {
		return n, err
	}
	if pe := (*fs.PathError)(nil); errors.As(err, &pe) {
		err = pe.Err
	}
	return n, fmt.Errorf("the evidence is not read: %w", err)
}
