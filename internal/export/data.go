package export

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/refs"
	"github.com/abno525/yars/internal/store"
)

// DataFormats are the formats of a data destination and of the Data downloads.
var DataFormats = []string{"csv", "json", "sarif"}

// dataMax is the largest file Data makes; tests lower it.
var dataMax = maxOutput

// Data writes the findings of in, in report order, as one of DataFormats:
// <eng>.csv, <eng>.json or <eng>.sarif. It runs no program and reads no
// attachment. It looks at ctx before each finding.
func Data(ctx context.Context, format string, in Input) (Result, error) {
	var b []byte
	err := in.unreadOrder()
	if format == "json" { // the others hold the findings alone
		err = in.Unread()
	}
	if err != nil {
		return Result{}, err
	}
	switch format {
	case "csv":
		b, err = dataCSV(ctx, in)
	case "json":
		b, err = dataJSON(ctx, in)
	case "sarif":
		b, err = dataSARIF(ctx, in)
	default:
		err = badDataFormat(format)
	}
	if err != nil {
		return Result{}, err
	}
	if len(b) > dataMax {
		return Result{}, errors.New("export file too large")
	}
	return Result{Filename: in.Engagement.ID + "." + format, ContentType: contentType(format), Data: b}, nil
}

func badDataFormat(format string) error {
	return fmt.Errorf("unknown data format %q (csv, json or sarif)", format)
}

// dataEnded is the error of a data file whose ctx ended, nil while it has not.
func dataEnded(ctx context.Context) error {
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return errors.New("export timed out")
	case ctx.Err() != nil:
		return errors.New("export cancelled")
	}
	return nil
}

// overrideReason is why the severity of m differs from its CVSS rating, "" when
// it does not.
func overrideReason(m finding.Meta) string {
	if _, over := store.Override(m); !over {
		return ""
	}
	return store.CleanSeverityReason(m.SeverityReason)
}

// retestResult is how the retest of m ended, "" for none and for a finding that
// is no copy.
func retestResult(m finding.Meta) string {
	if m.Retest == nil {
		return ""
	}
	return m.Result()
}

// csvColumns are the columns before those of the details table.
var csvColumns = []string{"engagement", "id", "title", "status", "severity", "cvss_score", "cvss_vector", "severity_reason", "retest_result", "assets", "references"}

func dataCSV(ctx context.Context, in Input) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("\uFEFF") // a spreadsheet reads the file as UTF-8 then
	w := csv.NewWriter(&b)
	w.UseCRLF = true
	line := func(cells []string) {
		for i, c := range cells {
			cells[i] = csvCell(c)
		}
		w.Write(cells) // to memory
	}
	line(append(append([]string{}, csvColumns...), in.Cfg.DetailsRows...))
	for _, f := range in.ordered() {
		if err := dataEnded(ctx); err != nil {
			return nil, err
		}
		m := f.Meta
		score, vector := "", ""
		if v, err := cvss.Parse(m.CVSS); err == nil {
			sc, _ := cvss.Score(v)
			score, vector = cvss.FormatScore(sc), v.String()
		}
		var assets, ids []string
		for _, a := range m.Assets {
			if name := assetName(a, true); name != "" {
				if result := assetResult(m, a); result != "" {
					name += ": " + result
				}
				assets = append(assets, name)
			}
		}
		known, _ := store.ReferencesOf(m)
		for _, r := range known {
			ids = append(ids, r.ID)
		}
		cells := []string{in.Engagement.ID, m.ID, m.Title, m.Status, sevOf(f), score, vector, overrideReason(m), retestResult(m),
			strings.Join(assets, "; "), strings.Join(ids, "; ")}
		for _, name := range in.Cfg.DetailsRows {
			cells = append(cells, m.Details[name])
		}
		line(cells)
	}
	w.Flush()
	return b.Bytes(), w.Error()
}

// csvFormula finds the sign, or its full-width form, that makes a cell a formula
// in a spreadsheet: at the cell's start, and behind a semicolon, where one in
// some languages starts a new cell.
var csvFormula = regexp.MustCompile(`(^|;[\s"]*)([=+\-@＝＋－＠])`)

// csvCell is s on one line, with a ' before a sign that would start a formula.
func csvCell(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ReplaceAll(s, "\r\n", "\n"))
	return csvFormula.ReplaceAllString(strings.TrimSpace(s), "$1'$2")
}

// dataJSON is a script's input with the version of its form.
func dataJSON(ctx context.Context, in Input) ([]byte, error) {
	docs := []scriptDoc{}
	for _, f := range in.ordered() {
		if err := dataEnded(ctx); err != nil {
			return nil, err
		}
		docs = append(docs, scriptDocOf(f, in))
	}
	doc := stdinDoc(in, docs)
	doc["version"] = 1
	return json.MarshalIndent(doc, "", "  ")
}

// The parts of a SARIF 2.1.0 file YARS writes.
type (
	sarifLog struct {
		Schema  string     `json:"$schema"`
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}
	sarifRun struct {
		Tool       sarifTool        `json:"tool"`
		Taxonomies []*sarifTaxonomy `json:"taxonomies,omitempty"`
		Results    []sarifResult    `json:"results"`
	}
	sarifTool struct {
		Driver sarifDriver `json:"driver"`
	}
	sarifDriver struct {
		Name           string      `json:"name"`
		InformationURI string      `json:"informationUri"`
		Rules          []sarifRule `json:"rules"`
	}
	sarifText struct {
		Text     string `json:"text"`
		Markdown string `json:"markdown,omitempty"`
	}
	sarifRule struct {
		ID               string          `json:"id"`
		ShortDescription sarifText       `json:"shortDescription"`
		Help             *sarifText      `json:"help,omitempty"`
		Properties       map[string]any  `json:"properties"`
		Relationships    []sarifRelation `json:"relationships,omitempty"`
	}
	sarifRelation struct {
		Target sarifTarget `json:"target"`
	}
	sarifTarget struct {
		ID            string             `json:"id"`
		ToolComponent sarifComponentName `json:"toolComponent"`
	}
	sarifComponentName struct {
		Name  string `json:"name"`
		Index int    `json:"index"`
	}
	// sarifTaxonomy is a list the findings' references are of: CWE or OWASP
	sarifTaxonomy struct {
		Name string       `json:"name"`
		Taxa []sarifTaxon `json:"taxa"`
	}
	sarifTaxon struct {
		ID               string     `json:"id"`
		ShortDescription *sarifText `json:"shortDescription,omitempty"`
		HelpURI          string     `json:"helpUri,omitempty"`
	}
	sarifResult struct {
		RuleID              string             `json:"ruleId"`
		RuleIndex           int                `json:"ruleIndex"`
		Kind                string             `json:"kind"`
		Level               string             `json:"level"`
		Message             sarifText          `json:"message"`
		Locations           []sarifLocation    `json:"locations,omitempty"`
		PartialFingerprints map[string]string  `json:"partialFingerprints"`
		Suppressions        []sarifSuppression `json:"suppressions,omitempty"`
	}
	sarifLocation struct {
		Physical *sarifPhysical `json:"physicalLocation,omitempty"`
		Logical  []sarifLogical `json:"logicalLocations,omitempty"`
	}
	sarifPhysical struct {
		Artifact sarifArtifact `json:"artifactLocation"`
	}
	sarifArtifact struct {
		URI string `json:"uri"`
	}
	sarifLogical struct {
		Name string `json:"name"`
		Kind string `json:"kind"`
	}
	sarifSuppression struct {
		Kind   string `json:"kind"`
		Status string `json:"status"`
	}
)

// dataSARIF is one run with a rule and a result for each finding.
func dataSARIF(ctx context.Context, in Input) ([]byte, error) {
	run := sarifRun{Results: []sarifResult{}, Tool: sarifTool{sarifDriver{Name: "YARS", InformationURI: "https://github.com/abno525/yars", Rules: []sarifRule{}}}}
	for i, f := range in.ordered() {
		if err := dataEnded(ctx); err != nil {
			return nil, err
		}
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, run.ruleOf(f, in))
		run.Results = append(run.Results, sarifResultOf(f, i, in))
	}
	return json.MarshalIndent(sarifLog{Schema: "https://json.schemastore.org/sarif-2.1.0.json", Version: "2.1.0", Runs: []sarifRun{run}}, "", "  ")
}

// ruleOf is the rule of f; it adds the IDs of f to the run's taxonomies.
func (run *sarifRun) ruleOf(f *finding.Finding, in Input) sarifRule {
	m, tags := f.Meta, []string{"security"}
	props := map[string]any{"severity": sevOf(f)}
	reason := overrideReason(m)
	if reason != "" {
		props["severity_reason"] = reason
	}
	if v, err := cvss.Parse(m.CVSS); err == nil {
		props["cvss"] = v.String()
		// who reads the score first would show the rating, not the team's severity
		if sc, _ := cvss.Score(v); reason == "" {
			props["security-severity"] = cvss.FormatScore(sc)
		}
	}
	r := sarifRule{ID: m.ID, ShortDescription: sarifText{Text: m.Title}, Properties: props}
	known, _ := store.ReferencesOf(m)
	for _, ref := range known {
		tags = append(tags, sarifTag(ref))
		if ref.Kind != refs.CVE { // a CVE is one vulnerability, no class of them
			r.Relationships = append(r.Relationships, sarifRelation{sarifTarget{ID: ref.ID, ToolComponent: run.taxon(ref)}})
		}
	}
	props["tags"] = tags
	var help []string
	for _, s := range sectionsOf(f, in) {
		if body := strings.Trim(s.Body, "\n"); strings.TrimSpace(body) != "" {
			help = append(help, "## "+s.Name+"\n\n"+body)
		}
	}
	if text := strings.Join(help, "\n\n"); text != "" {
		r.Help = &sarifText{Text: text, Markdown: text}
	}
	return r
}

// sarifTag is a reference as a tag: a CWE as code scanning tools write it
// (external/cwe/cwe-089), any other by its ID.
func sarifTag(r refs.Ref) string {
	if r.Kind != refs.CWE {
		return r.ID
	}
	n, _ := strconv.Atoi(strings.TrimPrefix(r.ID, "CWE-"))
	return fmt.Sprintf("external/cwe/cwe-%03d", n)
}

// taxon puts r into the taxonomy of its kind, once, and says which that is.
func (run *sarifRun) taxon(r refs.Ref) sarifComponentName {
	at := -1
	for i, t := range run.Taxonomies {
		if t.Name == r.Kind {
			at = i
		}
	}
	if at < 0 {
		at = len(run.Taxonomies)
		run.Taxonomies = append(run.Taxonomies, &sarifTaxonomy{Name: r.Kind})
	}
	t := run.Taxonomies[at]
	name := sarifComponentName{Name: r.Kind, Index: at}
	for _, x := range t.Taxa {
		if x.ID == r.ID {
			return name
		}
	}
	x := sarifTaxon{ID: r.ID, HelpURI: r.URL}
	if r.Name != "" {
		x.ShortDescription = &sarifText{Text: r.Name}
	}
	t.Taxa = append(t.Taxa, x)
	return name
}

// sarifResultOf is the result of f, whose rule has the number i.
func sarifResultOf(f *finding.Finding, i int, in Input) sarifResult {
	m := f.Meta
	r := sarifResult{RuleID: m.ID, RuleIndex: i, Kind: "fail", Level: sarifLevel(sevOf(f)), Message: sarifText{Text: m.Title},
		PartialFingerprints: map[string]string{"yars/v1": in.Engagement.ID + "/" + m.ID}}
	if m.Retest != nil {
		switch m.Result() {
		case "fixed":
			r.Kind = "pass"
		case "partially_fixed", "not_fixed":
		case "risk_accepted": // it is still there, and nobody is to act on it
			r.Suppressions = []sarifSuppression{{Kind: "external", Status: "accepted"}}
		default: // not retested, or not yet
			r.Kind = "open"
		}
	}
	if r.Kind != "fail" {
		r.Level = "none" // only a failure has another
	}
	for _, a := range m.Assets {
		if r.Kind != "pass" && assetResult(m, a) == "fixed" {
			continue // the problem is not there any more
		}
		if l, ok := sarifLocationOf(a); ok {
			r.Locations = append(r.Locations, l)
		}
	}
	return r
}

func sarifLevel(severity string) string {
	switch severity {
	case "critical", "high":
		return "error"
	case "low", "info":
		return "note"
	}
	return "warning"
}

// sarifLocationOf is where the asset a is: its URL as an address when it is a
// whole one, else by its name, and its host. ok is false for an asset with
// neither.
func sarifLocationOf(a finding.Asset) (l sarifLocation, ok bool) {
	uri := wholeURL(a.URL)
	if uri != "" {
		l.Physical = &sarifPhysical{sarifArtifact{uri}}
	}
	host := hostPort(a)
	if link := strings.TrimSpace(a.URL); link != "" && (uri == "" || host == "" && strings.TrimSpace(a.Port) != "") {
		if host == "" {
			link = assetName(a, false) // with a port that is set apart from it
		}
		l.Logical = append(l.Logical, sarifLogical{Name: link, Kind: "url"})
	}
	if host != "" {
		l.Logical = append(l.Logical, sarifLogical{Name: host, Kind: "host"})
	}
	return l, l.Physical != nil || l.Logical != nil
}

// wholeURL is s as a valid URI, "" when it has no scheme, no host or a host no
// URI can have: a placeholder such as <tenant>, or an IPv6 address with a zone.
func wholeURL(s string) string {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Scheme == "" || u.Host == "" || strings.ContainsAny(u.Hostname(), `<>"[]%`) {
		return ""
	}
	// String writes the brackets of a path and a fragment, and all of a query,
	// as they were typed
	u.RawPath, u.RawFragment = cleanPart(u.EscapedPath()), cleanPart(u.EscapedFragment())
	u.RawQuery = cleanPart(u.RawQuery)
	return u.String()
}

// cleanPart escapes what a path, a query or a fragment may not hold as it is.
func cleanPart(p string) string {
	isHex := func(i int) bool { return i < len(p) && strings.IndexByte("0123456789abcdefABCDEF", p[i]) >= 0 }
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte("\"<>\\^`{|}[]", c) >= 0 || c == '%' && !(isHex(i+1) && isHex(i+2)) {
			fmt.Fprintf(&b, "%%%02X", c)
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}
