package export

import (
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// Word is the key of a fixed word of a report: one that YARS prints, not one
// the team wrote.
type Word string

const (
	wPentest Word = "cover.pentest"
	wRetest  Word = "cover.retest"
	wVersion Word = "cover.version"
	wTesting Word = "cover.testing"
	wDate    Word = "cover.date"
	wTesters Word = "cover.testers"
	wClient  Word = "cover.client"
	wRisk    Word = "cover.risk"

	wIssueHead  Word = "issue.head"
	wIssueDraft Word = "issue.draft"
	wIssueFinal Word = "issue.final"

	wContents    Word = "chapter.contents"
	wControl     Word = "chapter.control"
	wSummary     Word = "chapter.summary"
	wScope       Word = "chapter.scope"
	wFindings    Word = "chapter.findings"
	wAppendix    Word = "chapter.appendix"
	wCtlVersion  Word = "control.version"
	wCtlStatus   Word = "control.status"
	wCtlDate     Word = "control.date"
	wCtlAuthor   Word = "control.author"
	wCtlChange   Word = "control.change"
	wTargets     Word = "scope.targets"
	wOutOfScope  Word = "scope.out"
	wTarget      Word = "scope.target"
	wTargetNote  Word = "scope.note"
	wFactEng     Word = "fact.engagement"
	wFactClient  Word = "fact.client"
	wFactType    Word = "fact.type"
	wFactTesting Word = "fact.testing"
	wFactCount   Word = "fact.findings"
	wOvNumber    Word = "overview.number"
	wOvFinding   Word = "overview.finding"
	wOvSeverity  Word = "overview.severity"
	wOvResult    Word = "overview.result"
	wOvNew       Word = "overview.new"

	wSeverity     Word = "finding.severity"
	wRating       Word = "finding.rating"
	wRetestResult Word = "finding.retest"
	wRetestAssets Word = "finding.retestassets"
	wAssets       Word = "finding.assets"
	wNone         Word = "finding.none"

	wExplanation Word = "cvss.explanation"
	wMetric      Word = "cvss.metric"
	wValue       Word = "cvss.value"
	wWhy         Word = "cvss.why"

	wCoverage    Word = "chapter.coverage"
	wCovChapter  Word = "coverage.chapter"
	wCovTests    Word = "coverage.tests"
	wCovID       Word = "coverage.id"
	wCovTest     Word = "coverage.test"
	wCovState    Word = "coverage.state"
	wCovFindings Word = "coverage.findings"
	wCovNote     Word = "coverage.note"

	wWithdrawn     Word = "chapter.withdrawn"
	wWdTitle       Word = "withdrawn.title"
	wWdType        Word = "withdrawn.type"
	wWdDuplicateOf Word = "withdrawn.duplicateof"

	wPictureGone  Word = "picture.removed"
	wPageFindings Word = "page.findings"
)

// KeyText is a key with its English text.
type KeyText struct {
	Key     Word
	English string
}

// words are all keys, in the order of the report. The names of the severities,
// the results of a retest, the types of a withdrawal and CVSS come from where
// YARS has them; "CVSS" itself is the same in every language and has no key.
var words = func() []KeyText {
	out := []KeyText{
		{wPentest, "Penetration test report"}, {wRetest, "Retest report"}, {wVersion, "version"},
		{wTesting, "Testing"}, {wDate, "Date"}, {wTesters, "Testers"}, {wClient, "Client"}, {wRisk, "Overall risk"},
		{wIssueHead, "VERSION"}, {wIssueDraft, store.IssueDraft}, {wIssueFinal, store.IssueFinal},
		{wContents, "Contents"}, {wControl, "Document control"}, {wSummary, "Executive summary"}, {wScope, "Scope and overview"}, {wFindings, "Findings"}, {wAppendix, "Appendix"},
		{wCtlVersion, "Version"}, {wCtlStatus, "Status"}, {wCtlDate, "Date"}, {wCtlAuthor, "Author"}, {wCtlChange, "Change"},
		{wTargets, "Targets"}, {wOutOfScope, "Out of scope"}, {wTarget, "Target"}, {wTargetNote, "Note"},
		{wFactEng, "Engagement"}, {wFactClient, "Client"}, {wFactType, "Type"}, {wFactTesting, "Testing"}, {wFactCount, "Findings"},
		{"type.pentest", "pentest"}, {"type.retest", "retest"},
		{wOvNumber, "No."}, {wOvFinding, "Finding"}, {wOvSeverity, "Severity"}, {wOvResult, "Result"}, {wOvNew, "New"},
		{wSeverity, "Severity"}, {wRating, "CVSS rating"}, {wRetestResult, "Retest result"}, {wRetestAssets, "Retest by asset"}, {wAssets, "Affected assets"}, {wNone, "No findings."},
	}
	for _, r := range workflow.RetestResults {
		out = append(out, KeyText{retestKey(r), workflow.RetestLabel(r)})
	}
	out = append(out, KeyText{wExplanation, "CVSS explanation"}, KeyText{wMetric, "Metric"}, KeyText{wValue, "Value"}, KeyText{wWhy, "Explanation"})
	out = append(out, cvssWords()...)
	for _, s := range config.RatingSeverities {
		out = append(out, KeyText{severityKey(s), s})
	}
	out = append(out, KeyText{wCoverage, "Test coverage"}, KeyText{wCovChapter, "Chapter"}, KeyText{wCovTests, "Tests"},
		KeyText{coverageKey(store.CoverageTested), "Tested"}, KeyText{coverageKey(store.CoverageNotTested), "Not tested"}, KeyText{coverageKey(store.CoverageNotApplicable), "Not applicable"},
		KeyText{wCovID, "ID"}, KeyText{wCovTest, "Test"}, KeyText{wCovState, "State"}, KeyText{wCovFindings, "Findings"}, KeyText{wCovNote, "Note"})
	out = append(out, KeyText{wWithdrawn, "Withdrawn findings"}, KeyText{wWdTitle, "Title"}, KeyText{wWdType, "Type"}, KeyText{wWdDuplicateOf, "Duplicate of"})
	for _, typ := range workflow.WithdrawTypes {
		out = append(out, KeyText{withdrawKey(typ), workflow.WithdrawLabel(typ)})
	}
	return append(out, KeyText{wPictureGone, "image removed"}, KeyText{wPageFindings, "findings"})
}()

// cvssWords are the metrics and values of CVSS, of both versions. What they
// share is there once.
func cvssWords() []KeyText {
	var out []KeyText
	seen := map[Word]bool{}
	add := func(k Word, name string) {
		if !seen[k] {
			seen[k] = true
			out = append(out, KeyText{k, name})
		}
	}
	for _, ver := range cvss.Versions() {
		for _, m := range cvss.MetricsOf(ver) {
			add(metricKey(m.Key), m.Name)
			for _, v := range m.Values {
				add(valueKey(m.Key, v.Code), v.Name)
			}
		}
	}
	return out
}

// english is the table by key.
var english = func() Words {
	out := Words{}
	for _, w := range words {
		out[w.Key] = w.English
	}
	return out
}()

func retestKey(result string) Word { return Word("retest." + strings.ReplaceAll(result, "_", "")) }

func withdrawKey(typ string) Word { return Word("withdrawn." + strings.ReplaceAll(typ, "_", "")) }

func coverageKey(state string) Word { return Word("coverage." + strings.ReplaceAll(state, "-", "")) }

func metricKey(metric string) Word { return Word("cvss." + strings.ToLower(metric)) }

func valueKey(metric, code string) Word { return metricKey(metric) + Word("."+strings.ToLower(code)) }

const (
	severityPrefix = "severity."
	issuePrefix    = "issue."
)

func severityKey(sev string) Word { return Word(severityPrefix + sev) }

// Words are a language's texts by key. A key it does not have is English.
type Words map[Word]string

func (w Words) text(k Word) string {
	if s := w[k]; s != "" {
		return s
	}
	return english[k]
}

// or is the text of k, and s where the table has no such key: a value that is
// the team's own, or that no table knows.
func (w Words) or(k Word, s string) string {
	if t := w.text(k); t != "" {
		return t
	}
	return s
}

// severity is a severity as the report prints it. One the team added is
// printed as it is written.
func (w Words) severity(sev string) string { return w.or(severityKey(sev), sev) }

// result is how a finding copied into a retest ended, a dash without a result:
// "Not retested" is one that somebody gave.
func (w Words) result(m finding.Meta) string { return w.outcome(m.Result()) }

// outcome is the same for the code of a result, "" for none.
func (w Words) outcome(result string) string { return w.or(retestKey(result), "—") }

// status is the status of an issued version as the report prints it.
func (w Words) status(s string) string { return w.or(Word(issuePrefix+s), s) }

// t is a fixed word in the language of the report. It is a person's text: who
// prints it escapes it.
func (in Input) t(k Word) string { return in.Brand.Words.text(k) }

// Keys are all keys with their English text, in the order of the report.
func Keys() []KeyText { return slices.Clone(words) }

// Missing are the keys w has no text for, in the order of the report.
func (w Words) Missing() []Word {
	var out []Word
	for _, k := range words {
		if w[k.Key] == "" {
			out = append(out, k.Key)
		}
	}
	return out
}
