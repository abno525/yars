// Package export turns an engagement's findings into client deliverables
// through pluggable exporters configured in .yars/exporters/*.yaml: pandoc
// (docx, pdf, html, odt, …), Confluence (HTML download or REST push), Jira,
// scripts and data files (CSV, JSON, SARIF).
package export

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/program"
	"github.com/abno525/yars/internal/refs"
	"github.com/abno525/yars/internal/store"
)

type ConfluenceConf struct {
	BaseURL  string `yaml:"base_url,omitempty"`
	Space    string `yaml:"space,omitempty"`
	ParentID string `yaml:"parent_id,omitempty"`
	UserEnv  string `yaml:"user_env,omitempty"`
	TokenEnv string `yaml:"token_env,omitempty"`
}

// JiraConf is a Jira project that gets one issue per finding.
type JiraConf struct {
	BaseURL   string `yaml:"base_url,omitempty"`
	Project   string `yaml:"project,omitempty"`
	IssueType string `yaml:"issue_type,omitempty"`
	UserEnv   string `yaml:"user_env,omitempty"`
	TokenEnv  string `yaml:"token_env,omitempty"`
	// Priorities names the Jira priority of a severity ("" sends none); a
	// severity it does not name keeps Jira's default name (priority).
	Priorities map[string]string `yaml:"priorities,omitempty"`
	// Attachments uploads the pictures and the files a finding's text uses to
	// its issue. A version before 1.1 does not load a file with the key, so it is
	// written only when it is on.
	Attachments bool `yaml:"attachments,omitempty"`
}

type Exporter struct {
	ID           string          `yaml:"-"`
	Name         string          `yaml:"name"`
	Type         string          `yaml:"type"`
	Format       string          `yaml:"format,omitempty"`
	Template     string          `yaml:"template,omitempty"`
	Args         []string        `yaml:"args,omitempty"`
	Script       string          `yaml:"script,omitempty"`
	Extension    string          `yaml:"extension,omitempty"`
	Statuses     []string        `yaml:"statuses,omitempty"`
	MarkReported *bool           `yaml:"mark_reported,omitempty"`
	Confluence   *ConfluenceConf `yaml:"confluence,omitempty"`
	Jira         *JiraConf       `yaml:"jira,omitempty"`
}

// Marks reports whether a successful export should mark findings reported:
// what mark_reported says, and without the key a destination that publishes
// to a service does, one that makes a file does not (the file is not yet in
// the client's hands when it is made).
func (e Exporter) Marks() bool {
	if e.MarkReported == nil {
		return e.Service()
	}
	return *e.MarkReported
}

// Service reports a destination that publishes to an outside service
// (Confluence REST, Jira) with a key, instead of producing a file.
func (e Exporter) Service() bool {
	return e.Type == "jira" || (e.Type == "confluence" && e.Confluence != nil && e.Confluence.BaseURL != "")
}

// PDF reports a destination that makes a PDF with pandoc: it has its own
// workers and its own time limit (Runner.PDFTimeout).
func (e Exporter) PDF() bool {
	return e.Type == "pandoc" && baseFormat(e.Format) == "pdf"
}

// ServiceName is the outside service a destination publishes to
// ("confluence", "jira"; "" for files): the name of personal keys.
func (e Exporter) ServiceName() string {
	if !e.Service() {
		return ""
	}
	return e.Type
}

// TokenEnv is the server's environment variable with the service key.
func (e Exporter) TokenEnv() string {
	switch {
	case e.Type == "jira" && e.Jira != nil:
		return e.Jira.TokenEnv
	case e.Confluence != nil:
		return e.Confluence.TokenEnv
	}
	return ""
}

// Host is the service's host name ("" for files).
func (e Exporter) Host() string {
	base := ""
	switch {
	case e.Type == "jira" && e.Jira != nil:
		base = e.Jira.BaseURL
	case e.Confluence != nil:
		base = e.Confluence.BaseURL
	}
	if u, err := url.Parse(base); err == nil {
		return u.Host
	}
	return ""
}

// KeyName names the personal keys a destination may send with: the
// service and its host ("jira@firm.atlassian.net"; "" for files). A key is
// only ever sent to the host it was stored for.
func (e Exporter) KeyName() string {
	if !e.Service() || e.Host() == "" {
		return ""
	}
	return e.ServiceName() + "@" + strings.ToLower(e.Host())
}

// Endpoint is where a service destination sends keys and which server
// keys it reads ("" for files).
func (e Exporter) Endpoint() string {
	if !e.Service() {
		return ""
	}
	base, user := "", ""
	switch {
	case e.Type == "jira" && e.Jira != nil:
		base, user = e.Jira.BaseURL, e.Jira.UserEnv
	case e.Confluence != nil:
		base, user = e.Confluence.BaseURL, e.Confluence.UserEnv
	}
	return e.Type + " " + strings.TrimRight(strings.TrimSpace(base), "/") + " " + user + " " + e.TokenEnv()
}

// Load reads every exporter in dir; invalid files are returned as errors.
func Load(dir string) ([]Exporter, []error) {
	entries, _ := os.ReadDir(dir) // in the order of their names
	var out []Exporter
	var errs []error
	for _, d := range entries {
		file := d.Name()
		if filepath.Ext(file) != ".yaml" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %v", file, err))
			continue
		}
		e, err := Parse(file, b)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %v", file, err))
			continue
		}
		out = append(out, e)
	}
	return out, errs
}

// IDRe is the form of an exporter's id (its file name without .yaml).
var IDRe = store.FileIDRe

// Parse reads one exporter file (<id>.yaml) as Load does, with the same
// checks.
func Parse(file string, b []byte) (Exporter, error) {
	var e Exporter
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&e); err != nil {
		return e, err
	}
	e.ID = strings.TrimSuffix(file, ".yaml")
	if e.Name == "" {
		e.Name = e.ID
	}
	// only finished findings leave YARS: never drafts, findings in
	// review or withdrawn ones
	e.Statuses = slices.DeleteFunc(e.Statuses, func(s string) bool { return s != "complete" && s != "reported" })
	if len(e.Statuses) == 0 {
		e.Statuses = []string{"complete"}
	}
	var err error
	switch {
	case e.Type == "pandoc" && !pandocFormat.MatchString(e.Format):
		err = errors.New("pandoc exporter needs a format like docx, pdf or html")
	case e.Type == "script" && (e.Script == "" || !safeWord.MatchString(e.Extension)):
		err = errors.New("script exporter needs script and a plain extension (letters/digits)")
	case e.Type == "jira":
		err = validJira(e.Jira)
	case e.Type == "data" && !slices.Contains(DataFormats, e.Format):
		err = badDataFormat(e.Format)
	case e.Type == "data" && (e.Template != "" || e.Script != "" || e.Extension != "" || len(e.Args) > 0 || e.Confluence != nil || e.Jira != nil):
		err = errors.New("data exporter takes format only")
	case e.Type != "pandoc" && e.Type != "script" && e.Type != "confluence" && e.Type != "data":
		err = fmt.Errorf("unknown type %q (pandoc, confluence, jira, script or data)", e.Type)
	default:
		err = validateArgs(e.Args)
	}
	if err == nil && e.Confluence != nil && e.Confluence.BaseURL != "" {
		c := e.Confluence
		switch {
		case c.Space == "" || c.UserEnv == "" || c.TokenEnv == "":
			err = errors.New("confluence push needs space, user_env and token_env")
		case !strings.HasPrefix(c.UserEnv, "CONFLUENCE_") || !strings.HasPrefix(c.TokenEnv, "CONFLUENCE_"):
			err = errors.New("confluence user_env/token_env must start with CONFLUENCE_ (other server secrets are off limits)")
		}
	}
	return e, err
}

// AdminOnly is the refusal of a save NeedsAdmin keeps to admins.
const AdminOnly = "address, space, parent page, project, issue type and key variables: admin only"

// adminPart is everything of a destination that is an admin's to set ("" for
// one that has nothing of it): a service's address and key variables (it
// gets the server's and the authors' keys) and where it publishes there: the
// project and issue type, or the space and parent page. Another project or
// space of the same server may be one outsiders read.
//
// A script destination and a pandoc destination have no such part: scripts,
// templates and pandoc arguments are a director's.
func (e Exporter) adminPart() string {
	const sep = "\x00"
	switch {
	case e.Type == "jira" && e.Jira != nil:
		// as it is read: a file that names no issue type means Bug
		return e.Endpoint() + sep + e.Target() + sep + issueType(e.Jira.IssueType)
	case e.Service():
		return e.Endpoint() + sep + e.Target() + sep + e.Confluence.ParentID
	}
	return ""
}

// NeedsAdmin reports whether saving ex over prev (nil: a new exporter)
// takes an admin: ex has a part that is an admin's to set (adminPart) and
// prev did not have that same part. Name, statuses, mark_reported, a script
// destination, a pandoc destination with its template and arguments, and
// turning a service into one of those are a director's.
func NeedsAdmin(prev *Exporter, ex Exporter) bool {
	part := ex.adminPart()
	return part != "" && (prev == nil || prev.adminPart() != part)
}

var safeWord = regexp.MustCompile(`^[a-z0-9_]+$`)

// pandocFormat is a pandoc format with its extensions turned on or off
// (docx+styles, markdown-smart+pipe_tables).
var pandocFormat = regexp.MustCompile(`^[a-z0-9_]+([+-][a-z0-9_]+)*$`)

// baseFormat is a pandoc format without its extensions.
func baseFormat(f string) string {
	if i := strings.IndexAny(f, "+-"); i >= 0 {
		return f[:i]
	}
	return f
}

// plainArgs and valueArgs are the pandoc arguments a destination can have: the
// options for how a document looks. Any other is refused, those for filters,
// templates and the output file among them, which YARS sets itself. The value of
// --variable and --metadata is passed on as it is written; a style and an engine
// are names without a path. Only a director or an admin sets the arguments, as
// they do a destination's script and template (adminPart).
var plainArgs = map[string]bool{"--toc": true, "--table-of-contents": true, "--number-sections": true, "-N": true,
	"--no-highlight": true, "--section-divs": true, "--standalone": true}
var valueArgs = []string{"--toc-depth=", "--shift-heading-level-by=", "--highlight-style=", "--pdf-engine=", "--variable=",
	"--metadata=", "--columns=", "--dpi=", "--wrap=", "--top-level-division=", "--number-offset="}

func validateArgs(args []string) error {
	for _, a := range args {
		if plainArgs[a] {
			continue
		}
		ok := false
		for _, p := range valueArgs {
			if v, found := strings.CutPrefix(a, p); found {
				pathy := p == "--highlight-style=" || p == "--pdf-engine="
				ok = !(pathy && strings.ContainsAny(v, `/\`))
			}
		}
		if !ok {
			return fmt.Errorf("pandoc argument %q is not allowed (presentation options only, e.g. --toc, --toc-depth=2, --number-sections, --variable=k:v)", a)
		}
	}
	return nil
}

type Input struct {
	Engagement store.Engagement
	Findings   []*finding.Finding
	Cfg        config.Config
	// Brand is the engagement's brand; BrandErr, when set, refuses every
	// report: all have its words and dates. A Jira issue and a script's input
	// have neither.
	Brand    Brand
	BrandErr error
	// Issue is the version the report is issued as; nil: a plain download.
	// Only the report and its PDF print it.
	Issue *Issue
	// Report is the engagement's report-level sections (Report tab), in
	// config order. ReportErrs are those that are not read: Report lacks them.
	// Each error here and below refuses the files that would have the part
	// (Unread); the preview shows the report without it.
	Report     []ReportText
	ReportErrs []SectionErr
	// Scope is the engagement's targets and what is out of scope (store.Scope).
	// ScopeErr, when set, says why it is not read.
	Scope    store.Scope
	ScopeErr error
	// Coverage is which tests of the guide were done (store.ReportCoverage).
	// CoverageErr, when set, says why it is not read.
	Coverage    store.Coverage
	CoverageErr error
	// Order is the order the team gave the findings (IDs, store.ReportOrder);
	// nil: by severity. OrderErr, when set, says why it is not read: the preview
	// goes by severity then.
	Order    []string
	OrderErr error
	// Withdrawn are listed at the end of the report, in this order. They are no
	// findings of it: nothing counts them. A Jira issue, a script's input and a
	// page pushed to Confluence do not have them.
	Withdrawn []AppendixRow
	// Testers is the cover's line of who tested (store.Testers); "" prints the
	// findings' authors. TestersErr, when set, says why it is not read: the
	// report is not issued.
	Testers    string
	TestersErr error
	// Attachment reads "attachments/<file>" of a finding (nil: images are
	// dropped). Only these files are ever embedded into a report.
	Attachment func(f *finding.Finding, rel string) ([]byte, bool)
	// ReportAttachment reads a picture of the report sections, as Attachment
	// does a finding's (nil: their images are dropped).
	ReportAttachment func(rel string) ([]byte, bool)
	// Creds is the sender's own key for a service destination; nil uses the
	// server's key from the environment.
	Creds *Creds
	// Known is the page or issue each finding (by ID) became at this
	// destination before; it is updated instead of making another. The
	// Confluence page that holds several findings is under PageKey.
	Known map[string]Remote
	// Files is what was uploaded before to the issues of a Jira destination
	// with attachments on. nil: nobody remembers (no database), so no file is
	// sent and the text is that of a destination without them.
	Files SentFiles
	// Sent, when set, is told of each Jira issue as soon as its text is there,
	// before its files and its status: a run that is cut off then leaves no
	// issue nobody remembers.
	Sent func(Item)
	// SkipStatus leaves out the read of a Jira issue's status after the send: a
	// run before it had Result.StatusFailed.
	SkipStatus bool
	// imageSrc, when set, replaces inlining: it stores an attachment and
	// returns the src to use (the HTML ZIP, the PDF and the Word report). f is
	// nil for a picture of the report sections, here and in attach.
	imageSrc func(f *finding.Finding, rel, ct string, data []byte) string
	// attach, when set, replaces inlining: it keeps an attachment for the
	// page and returns its file name there (the Confluence push).
	attach func(f *finding.Finding, rel, ct string, data []byte) string
	// jiraFile, when set, names the file of the issue that a picture (image) or
	// a link of the finding's text stands for; false: the issue does not get it.
	jiraFile func(f *finding.Finding, rel string, image bool) (string, bool)
	// strictImages keeps only pictures that decode (PNG, JPEG, GIF), of at
	// most maxPDFPixels: a PDF fails on a broken one, and Word shows a red
	// cross. The report leaves the logo out: both get it as a file.
	strictImages bool
	// word is the report for the Word theme: each picture has its size.
	word bool
	// preview is the report for the website: the pictures are those of the PDF,
	// each with its size there.
	preview bool
	// keepID is the text for one finding's own page: it is headed by the
	// finding's ID, not by its number.
	keepID bool
}

// PageKey is the key, in Input.Known and in the remembered pages, of the one
// Confluence page a push of several findings makes: no finding's ID.
const PageKey = ""

// ReportText is one report-level section: its name and Markdown body.
type ReportText struct {
	Name     string `json:"name"`
	Body     string `json:"body"`
	Appendix bool   `json:"appendix,omitempty"` // prints after the findings
}

// Issue is a version of the report (its status is store.IssueDraft or
// store.IssueFinal) with its document control rows, oldest first and its own
// last.
type Issue struct {
	Version, Status string
	Rows            []IssueRow
}

// head is the version in the head of the PDF's pages, in the words w: a draft is
// named one.
func (i *Issue) head(w Words) string {
	if i.Status == store.IssueFinal {
		return w.text(wIssueHead) + " " + i.Version
	}
	return strings.ToUpper(w.status(i.Status)) + " " + i.Version
}

// IssueRow is one version in the document control table, as it is printed.
type IssueRow struct{ Version, Status, Date, Author, Change string }

// Creds is a login for an outside service. Without a User the Token is a
// personal access token, which a self-hosted Confluence or Jira takes alone.
type Creds struct{ User, Token string }

// Ordered is the findings in report order (the preview's contents): those of
// the team's order (Order) as it lists them, then the others by severity
// (config order) and by the ID's number (store.CompareIDs).
func (in Input) Ordered() []*finding.Finding { return in.ordered() }

func (in Input) ordered() []*finding.Finding {
	fs := slices.Clone(in.Findings)
	place := make(map[string]int, len(in.Order))
	for i, id := range in.Order {
		place[id] = i
	}
	at := func(f *finding.Finding) int {
		if i, ok := place[f.Meta.ID]; ok {
			return i
		}
		return len(in.Order)
	}
	rank := func(f *finding.Finding) int {
		if i := slices.Index(in.Cfg.Severities, sevOf(f)); i >= 0 {
			return i
		}
		return len(in.Cfg.Severities)
	}
	sort.SliceStable(fs, func(i, j int) bool {
		if ai, aj := at(fs[i]), at(fs[j]); ai != aj {
			return ai < aj
		}
		if ri, rj := rank(fs[i]), rank(fs[j]); ri != rj {
			return ri < rj
		}
		return store.CompareIDs(fs[i].Meta.ID, fs[j].Meta.ID) < 0
	})
	return fs
}

// Numbers is each finding's number in this document, by ID: 1 to N in report
// order. It is for what points at a finding; the documents count while they
// write. Of two findings with one ID the first counts.
func (in Input) Numbers() map[string]int {
	out := make(map[string]int, len(in.Findings))
	for i, f := range in.ordered() {
		if _, ok := out[f.Meta.ID]; !ok {
			out[f.Meta.ID] = i + 1
		}
	}
	return out
}

func (in Input) subtitle() string {
	e := in.Engagement
	parts := []string{}
	if e.Client != "" {
		parts = append(parts, e.Client)
	}
	if p := in.period(); p != "" {
		parts = append(parts, p)
	}
	return strings.Join(parts, " · ")
}

// row is one line of a finding's summary table. Key says which: the word of its
// label, wCVSS, wRef, or "" for one of the team's. Ref is the reference of a wRef
// row, whose Value is its ID and name as text.
type row struct {
	Key          Word
	Label, Value string
	Ref          refs.Ref
}

// wCVSS is the row of the score and the vector, wRef one of a CWE, OWASP or CVE
// ID. Their labels have no key in the table of words: they are the names of the
// standards.
const (
	wCVSS Word = "cvss"
	wRef  Word = "reference"
)

// refRow is the row of the reference r.
func refRow(r refs.Ref, label string) row {
	return row{Key: wRef, Label: label, Value: strings.TrimSpace(r.ID + " " + r.Name), Ref: r}
}

// html is the row's value as HTML: a reference's ID leads to its page.
func (r row) html() string {
	if r.Ref.URL == "" {
		return esc(r.Value)
	}
	out := `<a href="` + attr(r.Ref.URL) + `">` + esc(r.Ref.ID) + "</a>"
	if r.Ref.Name != "" {
		out += " " + esc(r.Ref.Name)
	}
	return out
}

// summary is the table shown under each finding heading, in the words w.
func summary(f *finding.Finding, cfg config.Config, w Words) []row {
	m := f.Meta
	word := func(k Word, v string) row { return row{Key: k, Label: w.text(k), Value: v} }
	rows := []row{word(wSeverity, w.severity(sevOf(f)))}
	if score, vector := cvss.Text(m.CVSS); score != "" {
		rows = append(rows, row{Key: wCVSS, Label: "CVSS", Value: score + " (" + vector + ")"})
	}
	if rating, over := store.Override(m); over {
		rows = append(rows, word(wRating, w.severity(rating)))
	}
	if m.Retest != nil {
		rows = append(rows, word(wRetestResult, w.result(m)))
	}
	rows = append(rows, assetRows(m, w)...)
	rows = append(rows, refRows(m)...)
	for _, name := range cfg.DetailsRows {
		if v := strings.TrimSpace(m.Details[name]); v != "" {
			rows = append(rows, row{Label: name, Value: v})
		}
	}
	return rows
}

// assetRows are the rows of the finding's assets, in the words w: how each ended
// in a retest when one of them has a result, else the affected assets by host,
// port and URL. Each has a row of its own, as a row higher than a page is cut in
// the PDF, and the first row names them all. The note is the team's and is not
// printed.
func assetRows(m finding.Meta, w Words) []row {
	key, texts := wAssets, []string(nil)
	if m.Retest != nil {
		texts = assetResults(m.Assets, w)
	}
	if texts != nil {
		key = wRetestAssets
	} else {
		texts = assetNames(m.Assets)
	}
	var rows []row
	for i, v := range texts {
		r := row{Key: key, Value: v}
		if i == 0 {
			r.Label = w.text(key)
		}
		rows = append(rows, r)
	}
	return rows
}

// assetNames names each asset that has a host or a URL.
func assetNames(assets []finding.Asset) []string {
	var out []string
	for _, a := range assets {
		if name := assetName(a, true); name != "" {
			out = append(out, name)
		}
	}
	return out
}

// refRows are the rows of the finding's references, one for each as those of
// assetRows, the first of a kind with its name. A text under the key that is
// no ID is the team's own note and has no row.
func refRows(m finding.Meta) []row {
	known, _ := store.ReferencesOf(m)
	var rows []row
	for _, kind := range []string{refs.CWE, refs.OWASP, refs.CVE} {
		label := kind
		for _, r := range known {
			if r.Kind == kind {
				rows = append(rows, refRow(r, label))
				label = ""
			}
		}
	}
	return rows
}

// assetResult is how the retest of the asset a of m ended, "" for none and for a
// finding that is no copy.
func assetResult(m finding.Meta, a finding.Asset) string {
	if m.Retest == nil {
		return ""
	}
	return a.Outcome()
}

// assetResults names each asset with how its retest ended, in the words w, one
// text for each. None when no asset has a result. A row of the list with neither
// host nor URL names nothing and is left out.
func assetResults(assets []finding.Asset, w Words) []string {
	hosts := map[string]int{} // how many assets have the host and port
	for _, a := range assets {
		hosts[strings.ToLower(hostPort(a))]++
	}
	var out []string
	some := false
	for _, a := range assets {
		name := assetName(a, hosts[strings.ToLower(hostPort(a))] > 1)
		if name == "" {
			continue
		}
		some = some || a.Outcome() != ""
		out = append(out, name+": "+w.outcome(a.Outcome()))
	}
	if !some {
		return nil
	}
	return out
}

// hostPort is an asset's host with its port, "" without a host.
func hostPort(a finding.Asset) string {
	host, port := strings.TrimSpace(a.Host), strings.TrimSpace(a.Port)
	if host == "" || port == "" {
		return host
	}
	return host + ":" + port
}

// assetName is what a report calls an asset: its host and port, with the URL
// behind them when another asset shares them; without a host its URL, with a
// port set apart from it.
func assetName(a finding.Asset, shared bool) string {
	name, link, port := hostPort(a), strings.TrimSpace(a.URL), strings.TrimSpace(a.Port)
	switch {
	case name != "" && shared && link != "":
		return name + " (" + link + ")"
	case name == "" && link != "" && port != "":
		return link + " (:" + port + ")"
	}
	return cmp.Or(name, link)
}

// reasons lists the CVSS metrics with their explanations, in the words w: each
// non-standard one, and one at its standard that has a reason. Before them,
// why the severity differs from the rating.
func reasons(f *finding.Finding, cfg config.Config, w Words) [][3]string {
	v, err := cvss.Parse(f.Meta.CVSS)
	if err != nil {
		return nil
	}
	var out [][3]string
	if _, over := store.Override(f.Meta); over {
		out = append(out, [3]string{w.text(wSeverity), w.severity(f.Meta.Severity), store.CleanSeverityReason(f.Meta.SeverityReason)})
	}
	for _, mt := range v.Metrics() {
		r := f.Meta.CVSSReasons[mt.Key]
		if cfg.NonStandard(v, mt.Key) || strings.TrimSpace(r) != "" {
			out = append(out, [3]string{w.or(metricKey(mt.Key), mt.Name), w.or(valueKey(mt.Key, v[mt.Key]), v.ValueName(mt.Key)), r})
		}
	}
	return out
}

type Result struct {
	Filename, ContentType string
	Data                  []byte
	Pushed                bool   // published remotely (Confluence, Jira) instead of a file
	URL                   string // a push: the (first) page or issue
	// Items is, for a push, what each finding became. A Confluence push that
	// fails after it made its page returns that page here beside the error
	// (Pushed false): the caller remembers it, and the next push fills it.
	Items []Item
	// StatusFailed: Jira refused or did not answer the read of an issue's
	// status. The send stands; another read may wait as long.
	StatusFailed bool
}

// Item is one finding's page or issue. Action is "created" or "updated".
// Status is a Jira issue's after the send, zero when it was not read. NotFound is
// the issue the finding had, when Jira did not find it and this one was made.
type Item struct {
	ID, URL  string
	Remote   Remote
	Action   string
	Status   Status
	NotFound string
}

// Note is what whoever sent it should know of an item that arrived, "" for
// nothing. Jira answers for an issue the key may not see as for one that is
// deleted: there may be two now.
func (it Item) Note() string {
	if it.NotFound == "" {
		return ""
	}
	return it.NotFound + " was not found, a new issue was made"
}

// Remote is a page or issue at a service: the Jira issue key or the
// Confluence page id with its version.
type Remote struct {
	ID      string
	Version int
}

// Target is where a service destination publishes: its address and
// project or space ("" for files). A remembered page or issue only counts
// for the same target.
func (e Exporter) Target() string {
	switch {
	case e.Type == "jira" && e.Jira != nil:
		return strings.TrimRight(e.Jira.BaseURL, "/") + " " + e.Jira.Project
	case e.Service():
		return strings.TrimRight(e.Confluence.BaseURL, "/") + " " + e.Confluence.Space
	}
	return ""
}

// Runner executes exporters. Dir is .yars/exporters.
type Runner struct {
	Dir        string
	PandocPath string
	HTTP       httpDoer
	Getenv     func(string) string
	Timeout    time.Duration
	// PDFTimeout limits one PDF (default DefaultPDFTimeout); at most
	// pdfWorkers render at once, the others wait. A PDF's run is bounded by
	// the larger of Timeout and PDFTimeout.
	PDFTimeout time.Duration

	pdfOnce  sync.Once
	pdfSlots chan struct{}
	runOnce  sync.Once
	runSlots chan struct{}
}

// Slot waits for one of the export workers (at most exportWorkers exports
// run at once); release gives it back. Run takes one itself; a caller that
// builds a file without Run (the ZIPs) takes one with Slot. Under a ctx that
// holds a worker (Hold) it is that one.
func (r *Runner) Slot(ctx context.Context) (release func(), err error) {
	if release, ok := takeHeld(ctx, false); ok {
		return release, nil
	}
	return r.slot(ctx)
}

// slot is Slot for a worker of its own.
func (r *Runner) slot(ctx context.Context) (release func(), err error) {
	q := r.runQueue()
	select {
	case q <- struct{}{}:
		return func() { <-q }, nil
	case <-ctx.Done():
		return nil, notStarted(ctx, "export")
	}
}

// runQueue holds one token per export running.
func (r *Runner) runQueue() chan struct{} {
	r.runOnce.Do(func() { r.runSlots = make(chan struct{}, exportWorkers) })
	return r.runSlots
}

// notStarted is the error of a run whose wait for a worker ended: its
// request went away or its time ran out, in the words a finished run uses.
func notStarted(ctx context.Context, what string) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return errors.New(what + " not started: timed out")
	}
	return errors.New(what + " not started: cancelled")
}

const pdfWorkers = 2

// exportWorkers is how many exports run at once: each may hold up to
// maxOutput in memory.
const exportWorkers = 4

// DefaultPDFTimeout is how long one PDF may take when Runner.PDFTimeout is
// not set: xelatex over a long report with many pictures takes minutes.
const DefaultPDFTimeout = 10 * time.Minute

// ErrTimedOut is the error of a pandoc run that went past its time limit.
var ErrTimedOut = errors.New("pandoc timed out")

// pdfLimit is the time limit of one PDF.
func (r *Runner) pdfLimit() time.Duration {
	if r.PDFTimeout > 0 {
		return r.PDFTimeout
	}
	return DefaultPDFTimeout
}

// limit is how long a run may take: Timeout (120 s by default), a PDF the
// larger of Timeout and its own limit.
func (r *Runner) limit(pdf bool) time.Duration {
	limit := r.Timeout
	if limit == 0 {
		limit = 120 * time.Second
	}
	if pdf {
		limit = max(limit, r.pdfLimit())
	}
	return limit
}

// workers waits for the workers of one run; release gives them back.
func (r *Runner) workers(ctx context.Context, pdf bool) (release func(), err error) {
	if !pdf {
		return r.slot(ctx)
	}
	// first a PDF worker: a PDF in the queue holds no export worker
	pdfDone, err := r.pdfSlot(ctx)
	if err != nil {
		return nil, err
	}
	done, err := r.slot(ctx)
	if err != nil {
		pdfDone()
		return nil, err
	}
	return func() { done(); pdfDone() }, nil
}

// held is the workers Hold took, for the one run that uses them.
type held struct {
	pdf     bool
	used    atomic.Bool
	release func()
}

type heldKey struct{}

// takeHeld takes the workers ctx holds for a run of this kind; ok is false
// when it holds none, or they were taken before.
func takeHeld(ctx context.Context, pdf bool) (release func(), ok bool) {
	h, ok := ctx.Value(heldKey{}).(*held)
	if !ok || h.pdf != pdf || !h.used.CompareAndSwap(false, true) {
		return nil, false
	}
	return h.release, true
}

// Hold waits for the workers of one run (pdf: of a PDF), at most as long as the
// run may take, and returns a ctx for it: the first Run (or Slot) under that ctx
// waits for nothing and gives them back at its end. What is read after Hold goes out
// as it was read; before a Run alone, there is a wait in between. release gives
// the workers back when no run did.
func (r *Runner) Hold(ctx context.Context, pdf bool) (run context.Context, release func(), err error) {
	wait, cancel := context.WithTimeout(ctx, r.limit(pdf))
	defer cancel()
	release, err = r.workers(wait, pdf)
	if err != nil {
		return nil, nil, err
	}
	release = sync.OnceFunc(release)
	return context.WithValue(ctx, heldKey{}, &held{pdf: pdf, release: release}), release, nil
}

// Run executes exporter e on the input, at most for the run's limit. The wait
// for its workers counts, unless ctx holds them (Hold).
func (r *Runner) Run(ctx context.Context, e Exporter, in Input) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, r.limit(e.PDF()))
	defer cancel()
	release, ok := takeHeld(ctx, e.PDF())
	if !ok {
		var err error
		if release, err = r.workers(ctx, e.PDF()); err != nil {
			return Result{}, err
		}
	}
	defer release()
	switch e.Type {
	case "pandoc":
		return r.pandoc(ctx, e, in)
	case "confluence":
		return r.confluence(ctx, e, in)
	case "script":
		return r.script(ctx, e, in)
	case "jira":
		return r.jira(ctx, e, in)
	case "data":
		return Data(ctx, e.Format, in)
	}
	return Result{}, fmt.Errorf("unknown exporter type %q", e.Type)
}

// safePath resolves rel inside the exporters dir (symlinks included).
func (r *Runner) safePath(rel string) (string, error) {
	p, err := program.Inside(r.Dir, rel)
	if err == program.ErrOutside {
		return "", errors.New(rel + " is outside the exporters directory")
	}
	return p, err
}

const (
	maxOutput = 100 << 20
	// killWait is how long a killed script or pandoc may take to go
	killWait = 2 * time.Second
)

func tail(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 400 {
		s = "…" + s[len(s)-400:]
	}
	return s
}
