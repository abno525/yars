package rules

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/refs"
)

// Scripts get the retest result and the files the finding's sections use.
func TestDocRetestAndAttachments(t *testing.T) {
	f := finding.New("F-001", "SQLi", "alice", []string{"Description", "Impact"})
	f.SetSection("Description", "![a](attachments/shot.png)\n\nsee attachments/req.txt and ![b](attachments/shot.png)")
	f.SetSection("Impact", "![c](https://x/y.png) [log](attachments/log-2.txt)")
	f.Meta.Retest = &finding.Retest{Source: "old/F-001", Result: "not_fixed"}
	d := DocOf(f)
	if d.RetestResult != "not_fixed" {
		t.Fatalf("retest %q", d.RetestResult)
	}
	if got := strings.Join(d.Attachments, ","); got != "shot.png,req.txt,log-2.txt" {
		t.Fatalf("attachments %q", got)
	}
	b, _ := json.Marshal(d)
	if !strings.Contains(string(b), `"retest_result":"not_fixed"`) || !strings.Contains(string(b), `"attachments":["shot.png","req.txt","log-2.txt"]`) {
		t.Fatalf("json %s", b)
	}
	// the file's own key, as a push to be checked and a clone have it
	f.Meta.Retest, f.Meta.RetestResult = nil, "fixed"
	if b, _ = json.Marshal(DocOf(f)); !strings.Contains(string(b), `"retest_result":"fixed"`) {
		t.Fatalf("json %s", b)
	}
	// no retest, no files: empty values, never null
	b, _ = json.Marshal(DocOf(finding.New("F-002", "x", "alice", nil)))
	if !strings.Contains(string(b), `"retest_result":""`) || !strings.Contains(string(b), `"attachments":[]`) {
		t.Fatalf("json %s", b)
	}
}

// refDoc is the JSON of a finding with the front matter lines key.
func refDoc(t *testing.T, key string) string {
	t.Helper()
	f, err := finding.Parse([]byte("---\nid: F-001\ntitle: SQLi\nauthor: alice\n" + key + "---\n\n## Impact\n\nText.\n"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(DocOf(f))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Scripts get the finding's IDs with their pages, and no other text that
// stands among them: a script exporter would send it on.
func TestDocReferences(t *testing.T) {
	var want []refs.Ref
	for _, id := range []string{"CWE-89", "CVE-2024-3094"} {
		r, ok := refs.Of(id)
		if !ok {
			t.Fatal(id)
		}
		want = append(want, r)
	}
	got := refDoc(t, "references: [CWE-89, https://intranet.example/note, CVE-2024-3094]\n")
	var d struct {
		References []refs.Ref `json:"references"`
	}
	if err := json.Unmarshal([]byte(got), &d); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(d.References, want) {
		t.Errorf("references %+v, want %+v", d.References, want)
	}
	if strings.Contains(got, "intranet") {
		t.Errorf("a text that is no ID: %s", got)
	}
}

// Without an ID the JSON is the one from before the key was known: kept
// script results are found by it.
func TestDocWithoutReferences(t *testing.T) {
	const want = `{"id":"F-001","engagement":"","title":"SQLi","status":"","severity":"","cvss":"","cvss_reasons":{},"details":{},` +
		`"sections":[{"name":"Impact","body":"Text."}],"author":"alice","reviewers":null,"retest_result":"","attachments":[]}`
	for _, key := range []string{"", "references: see below\n", "references: []\n"} {
		if got := refDoc(t, key); got != want {
			t.Errorf("%q:\n%s\nwant:\n%s", key, got, want)
		}
	}
}

// Scripts get the co-authors, usernames only. Without one the JSON is the one
// from before the key was known.
func TestDocCoAuthors(t *testing.T) {
	const want = `"author":"alice","co_authors":["eve","bob"],"reviewers":null`
	if got := refDoc(t, "co_authors: [eve, the team, bob, alice]\n"); !strings.Contains(got, want) {
		t.Errorf("%s\nwant %s", got, want)
	}
	none := refDoc(t, "")
	for _, key := range []string{"co_authors: []\n", "co_authors: {a: b}\n", "co_authors: [the team]\n"} {
		if got := refDoc(t, key); got != none {
			t.Errorf("%q:\n%s\nwant:\n%s", key, got, none)
		}
	}
}

func TestDocFoundBy(t *testing.T) {
	const want = `"author":"alice","found_by":["eve","alice"],"reviewers":null`
	if got := refDoc(t, "found_by: [eve, the team, alice]\n"); !strings.Contains(got, want) {
		t.Errorf("%s\nwant %s", got, want)
	}
	none := refDoc(t, "")
	for _, key := range []string{"found_by: []\n", "found_by: {a: b}\n", "found_by: alice\n"} {
		if got := refDoc(t, key); got != none {
			t.Errorf("%q:\n%s\nwant:\n%s", key, got, none)
		}
	}
}

// Scripts get why a severity differs from the CVSS rating. Without a reason
// the JSON has no such key: kept script results are found by this JSON, and
// those of findings without one stay good.
func TestDocSeverityReason(t *testing.T) {
	f := finding.New("F-001", "SQLi", "alice", nil)
	f.Meta.Severity, f.Meta.CVSS = "medium", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	for _, reason := range []string{"", " "} {
		f.Meta.SeverityReason = reason
		if b, _ := json.Marshal(DocOf(f)); strings.Contains(string(b), "severity_reason") {
			t.Fatalf("reason %q: json %s", reason, b)
		}
	}
	f.Meta.SeverityReason = " lab host\n"
	if b, _ := json.Marshal(DocOf(f)); !strings.Contains(string(b), `"severity":"medium"`) || !strings.Contains(string(b), `"severity_reason":"lab host"`) {
		t.Fatalf("json %s", b)
	}
}
