package export

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/program"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/store"
)

// scriptDoc is a finding as a script reads it: as a rule script does, with the
// severity the report shows, its assets ([] for none), its score (null without a
// valid vector) and its sections as HTML.
type scriptDoc struct {
	rules.Doc
	Assets       []finding.Asset   `json:"assets"`
	CVSSScore    *float64          `json:"cvss_score"`
	HTMLSections map[string]string `json:"html_sections"`
}

// scriptDocs is the findings as a script reads them, in report order.
func scriptDocs(in Input) []scriptDoc {
	var docs []scriptDoc
	for _, f := range in.ordered() {
		docs = append(docs, scriptDocOf(f, in))
	}
	return docs
}

// scriptDocOf is f as a script reads it, with its sections in report order
// (sectionsOf): the list a script walks is the order of every other export, and
// the attachments follow it.
func scriptDocOf(f *finding.Finding, in Input) scriptDoc {
	g := *f // a copy: the finding keeps its file's order and severity
	g.Sections = sectionsOf(f, in)
	g.Meta.Severity, g.Meta.SeverityReason = sevOf(f), overrideReason(f.Meta)
	d := scriptDoc{Doc: rules.DocOf(&g), Assets: []finding.Asset{}, HTMLSections: map[string]string{}}
	for _, a := range f.Meta.Assets {
		a.Result = assetResult(f.Meta, a)
		d.Assets = append(d.Assets, a)
	}
	if v, err := cvss.Parse(f.Meta.CVSS); err == nil {
		sc, _ := cvss.Score(v)
		d.CVSSScore = &sc
	}
	for _, s := range f.Sections {
		var buf bytes.Buffer
		md.Convert([]byte(s.Body), &buf)
		d.HTMLSections[s.Name] = buf.String()
	}
	return d
}

// stdinDoc is what a script reads on stdin, with the findings docs. The JSON
// download is this document and a version.
func stdinDoc(in Input, docs []scriptDoc) map[string]any {
	type reportDoc struct {
		ReportText
		HTML string `json:"html"`
	}
	report := []reportDoc{}
	for _, rt := range in.Report { // without the pictures: the JSON has no place for them
		report = append(report, reportDoc{ReportText: rt, HTML: reportHTML(rt.Body, Input{}, false)})
	}
	eng := in.Engagement
	eng.Risk = store.RiskName(in.risk()) // as the reports print it
	eng.Testers = store.NameLine(in.testersLine())
	return map[string]any{"engagement": eng, "engagement_id": in.Engagement.ID, "findings": docs, "report": report,
		"scope": in.Scope.ForJSON(), "coverage": in.coverageDoc()}
}

func (r *Runner) script(ctx context.Context, e Exporter, in Input) (Result, error) {
	if err := in.Unread(); err != nil {
		return Result{}, err
	}
	p, err := r.safePath(e.Script)
	if err != nil {
		return Result{}, err
	}
	input, err := json.Marshal(stdinDoc(in, scriptDocs(in)))
	if err != nil {
		return Result{}, err
	}
	cmd := program.Command(ctx, killWait, p)
	cmd.Dir = filepath.Dir(p)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")}
	cmd.Stdin = bytes.NewReader(input)
	out, stderr := &program.Output{Max: maxOutput}, &program.Output{Max: 64 << 10}
	cmd.Stdout, cmd.Stderr = out, stderr
	if err := program.Run(cmd); err != nil {
		switch {
		case out.Over:
			return Result{}, errors.New("export script output too large")
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			return Result{}, errors.New("export script timed out")
		case ctx.Err() != nil: // the request went away
			return Result{}, errors.New("export cancelled")
		}
		return Result{}, fmt.Errorf("export script failed: %v: %s", err, tail(stderr.String()))
	}
	ext := strings.TrimPrefix(e.Extension, ".")
	return Result{Filename: in.Engagement.ID + "." + ext, ContentType: contentType(ext), Data: out.Bytes()}, nil
}
