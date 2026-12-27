package store

import (
	"bytes"
	"testing"

	"github.com/abno525/yars/internal/workflow"
)

// What an editor sends is checked under the lock against the status the finding
// had when the editor was opened: a merge, a withdrawal or an approval that came
// first refuses it, whoever sends it. Opened on the closed finding, or by
// something that is no editor, it is written as ever.
func TestEditFromAnEditorOpenedBefore(t *testing.T) {
	s, _, fd := ready(t)
	other, err := s.CreateFinding(eng, "XSS", alice)
	if err != nil {
		t.Fatal(err)
	}
	edit := func(opened string) error {
		u := uDora
		u.Opened = opened
		return s.UpdateSection(eng, fd, "Impact", "typed in one opened as "+opened, "", u)
	}
	want := func(what, opened, refusal string) {
		t.Helper()
		err := edit(opened)
		if refusal == "" && err != nil || refusal != "" && (!denied(err) || err.Error() != refusal) {
			t.Errorf("%s, opened as %q: %v, want %q", what, opened, err, refusal)
		}
	}

	want("a draft", "draft", "")
	if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); err != nil {
		t.Fatal(err)
	}
	want("in verification", "draft", "")
	want("in verification", "verification", "")
	if err := s.Transition(eng, fd, workflow.Clear, "", uBob); err != nil {
		t.Fatal(err)
	}
	if err := s.Transition(eng, fd, workflow.Approve, "", uDora); err != nil {
		t.Fatal(err)
	}
	for opened, refusal := range map[string]string{"draft": "not saved: F-001 is complete now", "verification": "not saved: F-001 is complete now", "complete": "", "": "", "no status": ""} {
		want("approved", opened, refusal)
	}
	if err := s.Transition(eng, fd, workflow.Report, "", uDora); err != nil {
		t.Fatal(err)
	}
	for opened, refusal := range map[string]string{"draft": "not saved: F-001 is reported now", "complete": "", "reported": ""} {
		want("reported", opened, refusal)
	}

	if err := s.Merge(eng, fd, other.Dir, uDora); err != nil {
		t.Fatal(err)
	}
	const merged = "not saved: F-001 was merged into F-002"
	for opened, refusal := range map[string]string{"draft": merged, "verification": merged, "complete": merged, "reported": merged, workflow.Withdrawn: "", "": ""} {
		want("merged", opened, refusal)
	}
	// a file goes the same way
	u := uDora
	u.Opened = "draft"
	if _, err := s.AddFile(eng, fd, "a.txt", bytes.NewReader([]byte("text")), u); !denied(err) || err.Error() != merged {
		t.Errorf("a file: %v", err)
	}
	// the author hears it too, not only who may not edit it
	u = uAlice
	u.Opened = "draft"
	if err := s.UpdateSection(eng, fd, "Impact", "hers", "", u); !denied(err) || err.Error() != merged {
		t.Errorf("the author: %v", err)
	}

	if err := s.Withdraw(eng, other.Dir, WithdrawAs{Type: "out_of_scope"}, "not in scope", uDora, nil); err != nil {
		t.Fatal(err)
	}
	u = uDora
	u.Opened = "draft"
	if err := s.UpdateSection(eng, other.Dir, "Impact", "typed", "", u); !denied(err) || err.Error() != "not saved: F-002 is withdrawn now" {
		t.Errorf("withdrawn: %v", err)
	}
}
