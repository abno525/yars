package db

import (
	"bytes"
	"os"
	"slices"
	"testing"
)

const dropScans = "057-drop-scans"

// beforeDropScans is the file of a database of the schema before the scan
// tables went, with a row in each of them that holds text, a finding, a lead
// that became one and a lead that did not.
func beforeDropScans(t *testing.T, text string) string {
	t.Helper()
	before := slices.IndexFunc(migrations, func(m migration) bool { return m.name == dropScans })
	if before < 0 {
		t.Fatalf("no migration %s", dropScans)
	}
	p := openAtVersion(t, legacySchema)
	d := rawDB(t, p)
	if err := d.migrateTo(p, migrations[:before]); err != nil {
		t.Fatal(err)
	}
	const issue = "INSERT INTO scan_issues(eng, tool, key, import, title, severity, score, description, solution, refs, evidence, state, ref) VALUES "
	for _, q := range []string{
		"INSERT INTO scan_imports(eng, ts, by_user, tool, file, size, issues, assets, new_issues, new_assets) VALUES ('acme', '', 'alice', 'csv', ?1, 1, 1, 1, 1, 1)",
		issue + "('acme', 'csv', '1', 1, ?1, 'high', '', '', '', '', '', 'finding', 'F-001-smb-signing')",
		issue + "('acme', 'csv', '2', 1, 't', 'high', '', ?1, '', '', '', 'finding', 'F-010')", // deleted since, and noted nowhere else
		issue + "('acme', 'csv', '3', 1, 't', 'high', '', '', ?1, '', '', 'lead', 'L-002')",
		issue + "('acme', 'csv', '4', 1, 't', 'high', '', '', '', '', ?1, 'new', '')",
		"INSERT INTO scan_assets(issue, host, url, port, note, import) VALUES (1, ?1, '', '443', '', 1)",
		"INSERT INTO scan_templates(tool, key, template, by_user, ts) VALUES ('csv', ?1, 'smb', 'alice', '')",
	} {
		if _, err := d.Exec(q, text); err != nil {
			t.Fatal(q, err)
		}
	}
	for _, q := range []string{
		"INSERT INTO used_numbers(eng, fid) VALUES ('acme', 'F-001')",
		"INSERT INTO finding_state(eng, fid, status) VALUES ('acme', 'F-001', 'verification')",
		"INSERT INTO board_notes(eng, num, title, host, author, state, finding, created) VALUES ('acme', 1, 'one', 'a.example.test', 'alice', 'confirmed', 'F-001', '')",
		"INSERT INTO board_notes(eng, num, title, host, author, state, created) VALUES ('acme', 2, 'two', 'b.example.test', 'alice', 'open', '')",
		"INSERT INTO board_messages(eng, num, ts, username, kind, text) VALUES ('acme', 2, '', 'alice', 'msg', 'as the scanner said')",
	} {
		if _, err := d.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	d.Close()
	return p
}

// The upgrade takes the tables of the scan imports away and leaves what was
// made of them: the findings, the leads and the numbers that are taken.
func TestDropScans(t *testing.T) {
	p := beforeDropScans(t, "x")
	d, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if left, err := column(d, "SELECT name FROM sqlite_master WHERE name LIKE 'scan%'"); err != nil || len(left) != 0 {
		t.Errorf("left: %v %v", left, err)
	}
	if s, err := d.State("acme", "F-001"); err != nil || s.Status != "verification" {
		t.Errorf("the finding: %+v %v", s, err)
	}
	if n, err := d.Note("acme", 1); err != nil || n.Finding != "F-001" || n.State != "confirmed" {
		t.Errorf("the lead of a finding: %+v %v", n, err)
	}
	if n, err := d.Note("acme", 2); err != nil || n.Title != "two" || n.Host != "b.example.test" || n.State != "open" {
		t.Errorf("the open lead: %+v %v", n, err)
	}
	if msgs, _, err := d.NoteMessages("acme", 2, 10); err != nil || len(msgs) != 1 || msgs[0].Text != "as the scanner said" {
		t.Errorf("its thread: %+v %v", msgs, err)
	}
	if ids, err := d.KnownIDs("acme"); err != nil || !slices.Equal(ids, []string{"F-001", "F-010"}) {
		t.Errorf("KnownIDs %v %v", ids, err)
	}
	// without the tables the step has nothing to do
	rerun(t, d, dropScans)
	if ids, err := d.KnownIDs("acme"); err != nil || len(ids) != 2 {
		t.Errorf("KnownIDs after the step ran again: %v %v", ids, err)
	}
}

// No deletion of an engagement reaches the text of the imports any more, so the
// upgrade overwrites it in the file, as a deletion does. The copy made before
// the upgrade has it.
func TestDroppedScansAreOverwritten(t *testing.T) {
	const marker = "marker7qx"
	p := beforeDropScans(t, marker)
	d, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, f := range []string{p, p + "-wal"} {
		b, err := os.ReadFile(f)
		if err != nil && (f == p || !os.IsNotExist(err)) {
			t.Fatal(err)
		}
		if n := bytes.Count(b, []byte(marker)); n != 0 {
			t.Errorf("%s has the text %d times", f, n)
		}
	}
	if b, err := os.ReadFile(p + ".before-v56"); err != nil || !bytes.Contains(b, []byte(marker)) {
		t.Errorf("the copy does not have the text: %v", err)
	}
}
