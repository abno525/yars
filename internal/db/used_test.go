package db

import (
	"slices"
	"testing"
)

func TestUsedNumbersMigration(t *testing.T) {
	const name = "054-used-numbers"
	if !slices.ContainsFunc(migrations, func(m migration) bool { return m.name == name }) {
		t.Fatalf("no migration %s", name)
	}
	d, _ := open(t)
	if _, err := d.Exec("DROP TABLE used_numbers"); err != nil {
		t.Fatal(err)
	}
	rerun(t, d, name)
	if _, err := d.FindingsGone("acme", "dora", []Gone{{"F-007", "F-007"}}); err != nil {
		t.Fatal(err)
	}
	rerun(t, d, name)
	if ids, err := d.KnownIDs("acme"); err != nil || !slices.Equal(ids, []string{"F-007"}) {
		t.Fatalf("after the step ran again: %v %v", ids, err)
	}
}

// An ID counts as used when any row names it: before the table of used numbers
// that was all there was to go by.
func TestKnownByAnyRow(t *testing.T) {
	d, _ := open(t)
	if _, err := d.Exec("INSERT INTO users(username, role, created) VALUES ('bob', 'reviewer', '')"); err != nil {
		t.Fatal(err)
	}
	for i, q := range []string{
		"INSERT INTO used_numbers(eng, fid) VALUES ('acme', 'F-001')",
		"INSERT INTO check_runs(eng, fid, content_hash, started, state, by_user) VALUES ('acme', 'F-002', 'h', '', 'done', 'bob')",
		"INSERT INTO dismissals(eng, fid, rule, quote_hash, level, by_user, at) VALUES ('acme', 'F-003', 'r', '', 'warning', 'bob', '')",
		"INSERT INTO redactions(eng, fid, name, at, by_user) VALUES ('acme', 'F-004', 'a.png', '', 'bob')",
		"INSERT INTO template_seen(eng, fid, commit_hash, by_user, at) VALUES ('acme', 'F-005', 'c', 'bob', '')",
		"INSERT INTO notifications(username, event, eng, fid, ts) VALUES ('bob', 'reply', 'acme', 'F-006', '')",
		"INSERT INTO board_notes(eng, num, title, author, state, finding, created) VALUES ('acme', 1, 't', 'bob', 'info', 'F-007', '')",
		"INSERT INTO export_remote(destination, eng, finding, remote_id, updated) VALUES ('jira', 'acme', 'F-008', '1', '')",
		"INSERT INTO export_files(destination, target, eng, finding, remote_id, name, sha256) VALUES ('jira', '', 'acme', 'F-009', '1', 'a', '')",
		"INSERT INTO scan_issues(eng, tool, key, import, title, severity, score, description, solution, refs, evidence, state, ref) VALUES ('acme', 'n', '1', 1, '', '', '', '', '', '', '', 'finding', 'F-010-smb-signing')",
		"INSERT INTO scan_issues(eng, tool, key, import, title, severity, score, description, solution, refs, evidence, state, ref) VALUES ('acme', 'n', '2', 1, '', '', '', '', '', '', '', 'finding', 'F-011')",
		"INSERT INTO finding_state(eng, fid, status, withdrawn_dup) VALUES ('acme', 'F-001', 'withdrawn', 'F-012')",
		// none of these names a finding
		"INSERT INTO board_notes(eng, num, title, author, state, finding, created) VALUES ('acme', 2, 't', 'bob', 'info', 'pending', '')",
		"INSERT INTO export_remote(destination, eng, finding, remote_id, updated) VALUES ('wiki', 'acme', '', '1', '')",
		"INSERT INTO notifications(username, event, eng, fid, ts) VALUES ('bob', 'retest', 'acme', '', '')",
		"INSERT INTO scan_issues(eng, tool, key, import, title, severity, score, description, solution, refs, evidence, state, ref) VALUES ('acme', 'n', '3', 1, '', '', '', '', '', '', '', 'lead', 'L-001')",
	} {
		if _, err := d.Exec(q); err != nil {
			t.Fatalf("%d: %v", i, err)
		}
	}
	want := []string{"F-001", "F-002", "F-003", "F-004", "F-005", "F-006", "F-007", "F-008", "F-009", "F-010", "F-011", "F-012"}
	if ids, err := d.KnownIDs("acme"); err != nil || !slices.Equal(ids, want) {
		t.Errorf("KnownIDs %v %v", ids, err)
	}
	for _, id := range want {
		if k, err := d.Known("acme", id); err != nil || !k {
			t.Errorf("Known(%s) %v %v", id, k, err)
		}
		if k, err := d.Known("beta", id); err != nil || k {
			t.Errorf("Known(%s) in another engagement: %v %v", id, k, err)
		}
	}
}

// The deletion of a finding gives its lead back as it was, with an entry that
// says so and the scan issue it came from; other leads stay.
func TestFindingsGone(t *testing.T) {
	d, _ := open(t)
	addScan(t, d, "acme", scanOf("1", "2"))
	for i, title := range []string{"one", "two", "three"} {
		n, err := d.CreateNote(Note{Eng: "acme", Title: title, Author: "alice", State: "info"}, "x")
		if err != nil {
			t.Fatal(err)
		}
		if i == 2 {
			continue
		}
		if err := d.ClaimNote("acme", n.Num); err != nil {
			t.Fatal(err)
		}
		if err := d.LinkNote("acme", n.Num, "alice", []string{"F-001", "F-0012"}[i]); err != nil {
			t.Fatal(err)
		}
	}
	l := scanIssues(t, d, "acme")
	if err := d.TakeScanIssue("acme", l[0].ID, "finding", "F-001-one"); err != nil {
		t.Fatal(err)
	}
	if err := d.TakeScanIssue("acme", l[1].ID, "finding", "F-0012-two"); err != nil {
		t.Fatal(err)
	}
	if fids, err := d.LedFindings("acme"); err != nil || !slices.Equal(fids, []string{"F-001", "F-0012"}) {
		t.Fatalf("LedFindings %v %v", fids, err)
	}
	leads, err := d.FindingsGone("acme", "dora", []Gone{{"F-001", "F-001"}, {"F-009", "F-009"}})
	if err != nil || !slices.Equal(leads, []int{1}) {
		t.Fatalf("leads %v %v", leads, err)
	}
	n, err := d.Note("acme", 1)
	if err != nil || n.Finding != "" || n.State != "info" {
		t.Errorf("the lead %+v %v", n, err)
	}
	msgs, _, err := d.NoteMessages("acme", 1, 10)
	if err != nil || len(msgs) != 3 || msgs[2].Kind != KindGone || msgs[2].Text != "F-001" || msgs[2].User != "dora" {
		t.Errorf("its thread %+v %v", msgs, err)
	}
	if n, _ := d.Note("acme", 2); n.Finding != "F-0012" {
		t.Errorf("another lead %+v", n)
	}
	l = scanIssues(t, d, "acme")
	if l[0].State != "lead" || l[0].Ref != "L-001" || l[1].State != "finding" || l[1].Ref != "F-0012-two" {
		t.Errorf("the scan issues %+v", l)
	}
	if ids, err := d.KnownIDs("acme"); err != nil || !slices.Equal(ids, []string{"F-001", "F-0012", "F-009"}) {
		t.Errorf("KnownIDs %v %v", ids, err)
	}
	if err := d.ClaimNote("acme", 1); err != nil {
		t.Errorf("the lead cannot become a finding again: %v", err)
	}
	// again: nothing more to do
	if leads, err := d.FindingsGone("acme", "dora", []Gone{{"F-001", "F-001"}}); err != nil || len(leads) != 0 {
		t.Errorf("a second time: %v %v", leads, err)
	}
}
