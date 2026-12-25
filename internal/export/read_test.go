package export

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Each format refuses for the parts it has and for no other: the CSV and the
// SARIF for the order alone, and one finding has no order.
func TestUnreadRefuses(t *testing.T) {
	const order = "the order of the findings cannot be read"
	bad := errors.New("does not load")
	parts := map[string]func(*Input){
		"the report section Scope cannot be read": func(in *Input) { in.ReportErrs = []SectionErr{{"Scope", bad}} },
		order:                              func(in *Input) { in.OrderErr = bad },
		"the targets cannot be read":       func(in *Input) { in.ScopeErr = bad },
		"the test coverage cannot be read": func(in *Input) { in.CoverageErr = bad },
	}
	pb, _ := fakePandoc(t, recordingPandoc)
	r, edir := runner(t, pb)
	writeFile(t, edir, "dump.sh", "#!/bin/sh\ncat\n", 0o755)
	run := func(e Exporter) func(Input) error {
		return func(in Input) error { _, err := r.Run(context.Background(), e, in); return err }
	}
	for name, c := range map[string]struct {
		make      func(Input) error
		orderOnly bool
	}{
		"pdf":        {run(Exporter{Type: "pandoc", Format: "pdf"}), false},
		"docx":       {run(Exporter{Type: "pandoc", Format: "docx"}), false},
		"script":     {run(Exporter{Type: "script", Script: "dump.sh", Extension: "json"}), false},
		"json":       {run(Exporter{Type: "data", Format: "json"}), false},
		"csv":        {run(Exporter{Type: "data", Format: "csv"}), true},
		"sarif":      {run(Exporter{Type: "data", Format: "sarif"}), true},
		"confluence": {run(Exporter{Type: "confluence"}), false},
		"HTML ZIP":   {func(in Input) error { _, err := HTMLZip(in); return err }, false},
		"Full ZIP":   {func(in Input) error { _, err := FullZip(io.Discard, in, t.TempDir(), nil, nil, nil); return err }, false},
	} {
		for why, spoil := range parts {
			in := input(t)
			spoil(&in)
			err := c.make(in)
			if refused, want := err != nil && err.Error() == why, !c.orderOnly || why == order; refused != want {
				t.Errorf("%s: %v; refused with %q: want %v", name, err, why, want)
			}
		}
		in := input(t)
		in.OrderErr, in.Findings = bad, in.Findings[:1]
		if err := c.make(in); err != nil && err.Error() == order {
			t.Errorf("%s: one finding is refused for its order", name)
		}
	}
}

// The Confluence page of several findings has the parts, a finding's own page
// has none of them.
func TestUnreadConfluencePage(t *testing.T) {
	calls := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		http.Error(w, "no", http.StatusTeapot)
	}))
	defer srv.Close()
	r, _ := runner(t, "")
	r.HTTP, r.Getenv = srv.Client(), func(string) string { return "x" }
	push := Exporter{ID: "push", Type: "confluence", Confluence: &ConfluenceConf{BaseURL: srv.URL, Space: "SEC", UserEnv: "U", TokenEnv: "T"}}
	in := input(t)
	in.ScopeErr = errors.New("does not load")
	if _, err := r.Run(context.Background(), push, in); err == nil || err.Error() != "the targets cannot be read" || calls != 0 {
		t.Errorf("several findings: %v after %d requests", err, calls)
	}
	in.Findings = in.Findings[:1]
	if _, err := r.Run(context.Background(), push, in); calls == 0 {
		t.Errorf("one finding is not sent: %v", err)
	}
}
