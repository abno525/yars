package db

import (
	"slices"
	"testing"
)

// oldRun stores a finished run of F-001 as versions before v60 did: results
// without a quote are keyed by their place alone. kinds are the steps.
func oldRun(t *testing.T, d *DB, started string, kinds map[string]string, rows ...CheckResult) int64 {
	t.Helper()
	id, err := d.StartRun("e", "F-001", "h", "bob", "")
	if err != nil {
		t.Fatal(err)
	}
	var steps []CheckStep
	for rule, kind := range kinds {
		steps = append(steps, CheckStep{RunID: id, Pos: len(steps), Rule: rule, Kind: kind, State: StepHits})
	}
	if err := d.AddSteps(steps); err != nil {
		t.Fatal(err)
	}
	for i := range rows {
		rows[i].Level = "warning"
		rows[i].QuoteHash = ViolationHash(rows[i].Target, rows[i].Quote)
	}
	if err := d.TxFor("e", func(tx *Tx) error { return tx.FinishRun(id, RunDone, "", rows) }); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec("UPDATE check_runs SET started = ? WHERE id = ?", started, id); err != nil {
		t.Fatal(err)
	}
	return id
}

// v60: what a script or an AI rule says without a quote is keyed by its
// message too. A dismissal made before goes on for the result it was given for
// and for the one that is there now, and covers nothing that is said later.
func TestDismissalsByMessageMigration(t *testing.T) {
	const name = "060-dismissals-by-message"
	d := openTest(t)
	kinds := map[string]string{"scr": "script", "ai-x": "ai", "need": "pattern", "gone": "script"}
	oldRun(t, d, "2026-12-01T10:00:00Z", kinds,
		CheckResult{Rule: "scr", Target: "finding", Message: "No CWE", Thread: "t1"},
		CheckResult{Rule: "ai-x", Target: "section:Impact", Message: "Vague"},
		CheckResult{Rule: "need", Target: "section:Impact", Message: "Name a CVE"},
		CheckResult{Rule: "scr", Target: "more:3", Message: "and 3 more"})
	oldRun(t, d, "2026-12-02T10:00:00Z", kinds, CheckResult{Rule: "scr", Target: "finding", Message: "No version", Thread: "t1"})
	last := oldRun(t, d, "2026-12-03T10:00:00Z", kinds,
		CheckResult{Rule: "scr", Target: "finding", Message: "No host", Thread: "t1"},
		CheckResult{Rule: "scr", Target: "title", Message: "No product"},
		CheckResult{Rule: "scr", Target: "finding", Message: "Quoted", Quote: "q"},
		CheckResult{Rule: "ai-x", Target: "section:Impact", Message: "Vague"},
		CheckResult{Rule: "need", Target: "section:Impact", Message: "Name a CVE"},
		CheckResult{Rule: "scr", Target: "more:3", Message: "and 3 more"},
		CheckResult{Rule: "ai-x", Target: "ai", Message: "AI check failed"})
	place := func(rule, target string) Dismissal {
		return Dismissal{Eng: "e", Fid: "F-001", Rule: rule, QuoteHash: ViolationHash(target, ""), Level: "warning", By: "bob", At: "2026-12-01T12:00:00Z", Reason: "fine", Covers: 1}
	}
	if err := d.TxFor("e", func(tx *Tx) error {
		for _, x := range []Dismissal{place("scr", "finding"), place("ai-x", "section:Impact"), place("need", "section:Impact"), place("scr", "more:3"), place("gone", "finding"),
			{Eng: "e", Fid: "F-001", Rule: "scr", QuoteHash: ViolationHash("finding", "q"), Level: "warning", By: "bob", At: "2026-12-03T12:00:00Z", Covers: 1}} {
			if err := tx.Dismiss(x); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		DismissKey("ai-x", SaidHash("section:Impact", "Vague")),
		DismissKey("gone", ViolationHash("finding", "")), // no run says what it was given for
		DismissKey("need", ViolationHash("section:Impact", "")),
		DismissKey("scr", SaidHash("finding", "No CWE")),
		DismissKey("scr", SaidHash("finding", "No host")),
		DismissKey("scr", ViolationHash("finding", "q")),
		DismissKey("scr", ViolationHash("more:3", "")),
	}
	slices.Sort(want)
	for range 2 { // and it may run again
		rerun(t, d, name)
		ds, err := d.Dismissals("e", "F-001")
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for k, x := range ds {
			got = append(got, k)
			if x.By != "bob" || x.Level != "warning" || x.Covers != 1 || x.At == "" {
				t.Errorf("the dismissal changed: %+v", x)
			}
		}
		if slices.Sort(got); !slices.Equal(got, want) {
			t.Fatalf("dismissals\n%q\nwant\n%q", got, want)
		}
	}
	// what was open is open and what was dismissed is dismissed: the script's
	// title result alone counts
	runs, err := d.LatestRuns([][2]string{{"e", "F-001"}})
	if err != nil || runs["e/F-001"].ID != last || runs["e/F-001"].Warnings != 1 {
		t.Fatalf("counts %+v %v", runs, err)
	}
	res, err := d.RunResults(last)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res {
		want := ViolationHash(r.Target, r.Quote)
		if r.Quote == "" && (r.Rule == "scr" || r.Rule == "ai-x") && r.Target != "ai" && r.Target != "more:3" {
			want = SaidHash(r.Target, r.Message)
		}
		if r.QuoteHash != want {
			t.Errorf("key of %+v, want %s", r, want)
		}
	}
}

// A run stored before runs kept their steps does not say what kind its rules
// were: its rows keep their key, and with them the dismissals.
func TestDismissalsByMessageWithoutSteps(t *testing.T) {
	d := openTest(t)
	oldRun(t, d, "2026-12-01T10:00:00Z", nil, CheckResult{Rule: "scr", Target: "finding", Message: "No CWE"})
	if err := d.TxFor("e", func(tx *Tx) error {
		return tx.Dismiss(Dismissal{Eng: "e", Fid: "F-001", Rule: "scr", QuoteHash: ViolationHash("finding", ""), Level: "warning", By: "bob"})
	}); err != nil {
		t.Fatal(err)
	}
	rerun(t, d, "060-dismissals-by-message")
	runs, err := d.LatestRuns([][2]string{{"e", "F-001"}})
	if err != nil || runs["e/F-001"].Warnings != 0 {
		t.Fatalf("counts %+v %v", runs, err)
	}
}

// A renamed section takes the results without a quote along, each under its
// own key, and their dismissals.
func TestRetargetResultsWithoutAQuote(t *testing.T) {
	d := openTest(t)
	id, err := d.StartRun("e", "F-001", "h", "bob", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.TxFor("e", func(tx *Tx) error {
		if err := tx.FinishRun(id, RunDone, "", []CheckResult{
			{Rule: "scr", Level: "warning", Target: "section:Impact", Message: "No host", QuoteHash: SaidHash("section:Impact", "No host")},
			{Rule: "scr", Level: "warning", Target: "section:Impact", Message: "No port", QuoteHash: SaidHash("section:Impact", "No port")},
		}); err != nil {
			return err
		}
		if err := tx.Dismiss(Dismissal{Eng: "e", Fid: "F-001", Rule: "scr", QuoteHash: SaidHash("section:Impact", "No host"), Level: "warning", By: "bob"}); err != nil {
			return err
		}
		return tx.RetargetResults("e", "F-001", "section:Impact", "section:Effect")
	}); err != nil {
		t.Fatal(err)
	}
	ds, err := d.Dismissals("e", "F-001")
	if err != nil || len(ds) != 1 || ds[DismissKey("scr", SaidHash("section:Effect", "No host"))].By != "bob" {
		t.Fatalf("dismissals %+v %v", ds, err)
	}
	if runs, err := d.LatestRuns([][2]string{{"e", "F-001"}}); err != nil || runs["e/F-001"].Warnings != 1 {
		t.Fatalf("counts %+v %v", runs, err)
	}
}
