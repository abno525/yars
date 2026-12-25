package store

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/testgit"
	"github.com/abno525/yars/internal/workflow"
)

// A content edit through YARS tells what changed (finding.updated).
func TestUpdatedEvent(t *testing.T) {
	s, _ := withEngagement(t)
	ref, err := s.CreateFinding(eng, "SQL injection", alice)
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	s.OnEvent(rec.add)
	if err := s.UpdateSection(eng, ref.Dir, "Impact", "Full read.", "", uAlice); err != nil {
		t.Fatal(err)
	}
	e := rec.last(EventUpdated)
	if e.Actor != "alice" || e.Fid != "F-001" || e.Dir != ref.Dir || !slices.Equal(e.Changed, []string{"Impact"}) {
		t.Fatalf("updated %+v", e)
	}
	s.UpdateSeverity(eng, ref.Dir, "high", "", alice)
	if e := rec.last(EventUpdated); !slices.Equal(e.Changed, []string{"Severity"}) || e.Severity != "high" {
		t.Fatalf("severity %+v", e)
	}
	// nothing changed: no event
	n := len(rec.kinds())
	s.UpdateSection(eng, ref.Dir, "Impact", "Full read.", "", uAlice)
	if len(rec.kinds()) != n {
		t.Fatalf("event for a no-op: %v", rec.kinds())
	}
	if _, err := s.AddAttachment(eng, ref.Dir, "shot.png", []byte("png"), uAlice); err != nil {
		t.Fatal(err)
	}
	if e := rec.last(EventUpdated); !slices.Contains(e.Changed, "Attachments") {
		t.Fatalf("attachment %+v", e)
	}
	// the reason of an override is part of the severity
	override(t, s, ref.Dir)
	if _, err := s.UpdateCVSSRows(eng, ref.Dir, CVSSChange{Severity: ptr("medium"), SeverityReason: "test data"}, uAlice); err != nil {
		t.Fatal(err)
	}
	if e := rec.last(EventUpdated); !slices.Equal(e.Changed, []string{"Severity"}) || e.Severity != "medium" {
		t.Fatalf("severity reason %+v", e)
	}
}

// The references have the name of their panel; another layout of the same
// list is no change.
func TestChangedPartsClassification(t *testing.T) {
	none, list, lines := refsFile(t, ""), refsFile(t, "references: [CWE-89]\n"), refsFile(t, "references:\n    - CWE-89\n")
	for _, c := range []struct {
		name     string
		old, cur *finding.Finding
		want     []string
	}{
		{"added", none, list, []string{"Classification"}},
		{"another ID", list, refsFile(t, "references: [CWE-79]\n"), []string{"Classification"}},
		{"a text made a list", refsFile(t, "references: CWE-89\n"), list, []string{"Classification"}},
		{"taken out", list, none, []string{"Classification"}},
		{"after the assets", none, refsFile(t, "assets:\n    - host: a.example\nretest_result: fixed\nreferences: [CWE-89]\n"), []string{"Assets", "Classification", "Retest result"}},
		{"a number made a text", refsFile(t, "references: 89\n"), refsFile(t, "references: \"89\"\n"), []string{"Classification"}},
		{"another layout", list, lines, nil},
	} {
		if got := changedParts(c.old, c.cur); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// A push into the main repo runs under the main repo's lock (no settings
// commit can land between the hook's check and git's checkout), and a push
// that checked its tree out without moving the branch leaves HEAD's tree.
func TestReceivePushMainRepo(t *testing.T) {
	s, dir := withEngagement(t)
	s.ReceivePush("", uBob, func() {
		if s.locks.main.TryLock() {
			s.locks.main.Unlock()
			t.Error("main repo push served without the main repo lock")
		}
		os.WriteFile(filepath.Join(dir, "README.md"), []byte("rejected push"), 0o644)
		if _, err := testgit.Try(dir, "add", "README.md"); err != nil {
			t.Error(err)
		}
	})
	if st := git(t, dir, "status", "--porcelain", "--untracked-files=no", "--ignore-submodules=all"); st != "" {
		t.Fatalf("main tree dirty after a push that did not land:\n%s", st)
	}
}

// The same for an engagement repo: a push that checked its tree out but
// never moved the branch leaves HEAD's tree behind.
func TestReceivePushRestoresEngagementTree(t *testing.T) {
	s, dir := withEngagement(t)
	ed := filepath.Join(dir, "engagements", eng)
	s.ReceivePush(eng, uBob, func() {
		os.WriteFile(filepath.Join(ed, "engagement.yaml"), []byte("rejected push"), 0o644)
		if _, err := testgit.Try(ed, "add", "engagement.yaml"); err != nil {
			t.Error(err)
		}
	})
	if st := git(t, ed, "status", "--porcelain", "--untracked-files=no"); st != "" {
		t.Fatalf("engagement tree dirty after a push that did not land:\n%s", st)
	}
}

// A director's push to an approved finding keeps it approved once the push
// lands: the approval moves to the new content. A push that checked its tree
// out but never moved the branch leaves the approval where it was; a push by
// anyone else moves nothing (the finding is back in verification).
func TestReceivePushCarriesApproval(t *testing.T) {
	s, dir, fd := ready(t)
	for _, step := range []struct {
		a workflow.Action
		u config.User
	}{{workflow.Submit, uAlice}, {workflow.Clear, uBob}, {workflow.Approve, uDora}} {
		if err := s.Transition(eng, fd, step.a, "", step.u); err != nil {
			t.Fatal(err)
		}
	}
	ed := filepath.Join(dir, "engagements", eng)
	p := filepath.Join(ed, "findings", fd, "finding.md")
	edit := func(impact string) {
		b, _ := os.ReadFile(p)
		f, err := finding.Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		f.SetSection("Impact", impact)
		os.WriteFile(p, f.Bytes(), 0o644)
	}
	approved := func() string {
		t.Helper()
		st, err := s.DB().State(eng, "F-001")
		if err != nil {
			t.Fatal(err)
		}
		return st.ApprovedHash
	}
	was := approved()
	s.ReceivePush(eng, uDora, func() { edit("never landed") })
	if got := approved(); got != was {
		t.Fatalf("a push that did not land moved the approval: %s, was %s", got, was)
	}
	if m := load(t, s, fd).F.Meta; m.Status != "complete" {
		t.Fatalf("after a push that did not land: %s", m.Status)
	}
	s.ReceivePush(eng, uDora, func() {
		edit("Director's polish.")
		git(t, ed, "commit", "-qam", "director's push")
	})
	if m := load(t, s, fd).F.Meta; m.Status != "complete" {
		t.Fatalf("a director's push sent the finding back to %s", m.Status)
	}
	raw, _ := os.ReadFile(p)
	if got := approved(); got != ApprovalHash(raw) {
		t.Fatalf("approval %s, content %s", got, ApprovalHash(raw))
	}
	s.ReceivePush(eng, uBob, func() {
		edit("A reviewer's words.")
		git(t, ed, "commit", "-qam", "reviewer's push")
	})
	if m := load(t, s, fd).F.Meta; m.Status != "verification" {
		t.Fatalf("a reviewer's push kept the approval: %s", m.Status)
	}
}

// A push that sets a copy's retest result does what the website does: the
// stored one goes, the chat has the row, and the result is told after the
// edit. One that takes it out, or changes something else, tells no result.
func TestPushedRetestResult(t *testing.T) {
	s, dir, fd := ready(t)
	oldCopy(t, s, fd, "fixed")
	ed := filepath.Join(dir, "engagements", eng)
	rec := &recorder{}
	s.OnEvent(rec.add)
	var changes []string
	s.OnChange(func(c Change) { changes = append(changes, c.Fid+" "+c.Kind) })
	push := func(what string, value any, impact string) (kinds, seen []string) {
		t.Helper()
		before := len(rec.kinds())
		changes = nil
		s.ReceivePush(eng, uAlice, func() {
			p := filepath.Join(ed, "findings", fd, "finding.md")
			b, _ := os.ReadFile(p)
			f, err := finding.Parse(b)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.SetMeta("retest_result", value); err != nil {
				t.Fatal(err)
			}
			if impact != "" {
				f.SetSection("Impact", impact)
			}
			os.WriteFile(p, f.Bytes(), 0o644)
			git(t, ed, "commit", "-qam", what)
		})
		return rec.kinds()[before:], changes
	}
	chatRows := func(want ...string) {
		t.Helper()
		if got := events(t, s, fd); !slices.Equal(got, want) {
			t.Fatalf("chat %q, want %q", got, want)
		}
	}

	kinds, seen := push("not fixed", "not_fixed", "")
	if !slices.Equal(kinds, []string{EventUpdated, EventRetestResult}) || !slices.Contains(seen, "F-001 chat") || !slices.Contains(seen, "F-001 content") {
		t.Fatalf("events %v, changes %v", kinds, seen)
	}
	if e := rec.last(EventUpdated); !slices.Equal(e.Changed, []string{"Retest result"}) || e.Actor != "alice" {
		t.Fatalf("updated %+v", e)
	}
	if e := rec.last(EventRetestResult); e.State != "not_fixed" || e.Actor != "alice" || e.Fid != "F-001" {
		t.Fatalf("result %+v", e)
	}
	if st := stateOf(t, s, fd); st.RetestResult != "" || st.RetestSource == "" {
		t.Fatalf("state %+v", st)
	}
	chatRows("alice:retest:Not fixed")

	if kinds, _ := push("another part", "not_fixed", "Text."); !slices.Equal(kinds, []string{EventUpdated}) {
		t.Fatalf("another part: %v", kinds)
	}
	if kinds, _ := push("removed", nil, "Text."); !slices.Equal(kinds, []string{EventUpdated}) || load(t, s, fd).F.Meta.Result() != "" {
		t.Fatalf("removed: %v, result %q", kinds, load(t, s, fd).F.Meta.Result())
	}
	chatRows("alice:retest:Not fixed")

	// the value the database still had, now in the file: nothing changed
	oldCopy(t, s, fd, "fixed")
	if kinds, _ := push("the stored one", "fixed", "Text."); !slices.Equal(kinds, []string{EventUpdated}) || stateOf(t, s, fd).RetestResult != "" {
		t.Fatalf("the stored one: %v, stored %q", kinds, stateOf(t, s, fd).RetestResult)
	}
	chatRows("alice:retest:Not fixed")
}

// A pushed attachment change drops the sign-offs of a finding in
// verification, as one through YARS does; a push that only renames the
// folder (the files move along, unchanged) keeps them.
func TestReceivePushAttachmentVoidsClearances(t *testing.T) {
	s, dir, fd := ready(t)
	s.Transition(eng, fd, workflow.Submit, "", uAlice)
	if err := s.Transition(eng, fd, workflow.Clear, "", uBob); err != nil {
		t.Fatal(err)
	}
	ed := filepath.Join(dir, "engagements", eng)
	cleared := func() []string { t.Helper(); return load(t, s, "F-001-renamed").F.Meta.ClearedBy }
	s.ReceivePush(eng, uDora, func() {
		git(t, ed, "mv", "findings/"+fd, "findings/F-001-renamed")
		git(t, ed, "commit", "-qm", "rename")
	})
	if c := cleared(); !slices.Equal(c, []string{"bob"}) {
		t.Fatalf("a rename dropped the sign-offs: %v", c)
	}
	s.ReceivePush(eng, uBob, func() {
		os.MkdirAll(filepath.Join(ed, "findings", "F-001-renamed", "attachments"), 0o755)
		os.WriteFile(filepath.Join(ed, "findings", "F-001-renamed", "attachments", "req.txt"), []byte("GET / HTTP/1.1\n"), 0o644)
		git(t, ed, "add", "-A")
		git(t, ed, "commit", "-qm", "attach")
	})
	if c := cleared(); len(c) != 0 {
		t.Fatalf("a pushed attachment kept the sign-offs: %v", c)
	}
}

// A push that renames the folder and changes the text in one tells the
// reviewers that their sign-offs are gone, as without the rename.
func TestReceivePushRenameVoids(t *testing.T) {
	s, dir, fd := ready(t)
	s.Transition(eng, fd, workflow.Submit, "", uAlice)
	if err := s.Transition(eng, fd, workflow.Clear, "", uBob); err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	s.OnEvent(rec.add)
	ed := filepath.Join(dir, "engagements", eng)
	s.ReceivePush(eng, uDora, func() {
		git(t, ed, "mv", "findings/"+fd, "findings/F-001-renamed")
		p := filepath.Join(ed, "findings", "F-001-renamed", "finding.md")
		b, _ := os.ReadFile(p)
		f, _ := finding.Parse(b)
		f.SetSection("Impact", "Renamed and edited.")
		os.WriteFile(p, f.Bytes(), 0o644)
		git(t, ed, "add", "-A")
		git(t, ed, "commit", "-qm", "rename and edit")
	})
	if u := rec.last(EventUpdated); !slices.Equal(u.Changed, []string{"Impact"}) || !slices.Equal(u.Voided, []string{"bob"}) {
		t.Fatalf("updated %+v", u)
	}
}

// A pushed AI switch has its row in the audit log, as one on the Settings tab.
// Another change of engagement.yaml has none, nor has a push that did not land.
func TestReceivePushAISwitch(t *testing.T) {
	s, dir := withEngagement(t)
	ed := filepath.Join(dir, "engagements", eng)
	p := filepath.Join(ed, "engagement.yaml")
	was, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	push := func(text string, lands bool) {
		t.Helper()
		s.ReceivePush(eng, uDora, func() {
			if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
			if lands {
				git(t, ed, "commit", "-qam", "engagement.yaml")
			}
		})
	}
	var want []db.AuditEntry
	check := func(what string) {
		t.Helper()
		if got := auditOf(t, s, "eng.ai"); !slices.Equal(got, want) {
			t.Errorf("%s: %+v, want %+v", what, got, want)
		}
	}
	text := string(was)
	push(text+"ai: off\n", false)
	check("not landed")
	push(text+"ai: off\n", true)
	want = []db.AuditEntry{{Actor: "dora", Action: "eng.ai", Target: eng, Detail: "off"}}
	check("off")
	push(text+"scope: the web shop\nai: off\n", true)
	check("another key")
	push(text+"ai: on\n", true)
	want = append([]db.AuditEntry{{Actor: "dora", Action: "eng.ai", Target: eng, Detail: "on"}}, want...)
	check("on")
	push(text, true)
	check("no key is on too")
}

// A title edit rewrites only the title line: a file without severity or
// cvss keys (pushed over git) gets no empty ones added.
func TestTitleEditOnlyTitle(t *testing.T) {
	s, dir := withEngagement(t)
	ref, err := s.CreateFinding(eng, "SQL injection", alice)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "engagements", eng, "findings", ref.Dir, "finding.md")
	os.WriteFile(p, []byte("---\nid: F-001\ntitle: SQL injection\nauthor: alice\n---\n\n## Description\n\nx\n"), 0o644)
	ed := filepath.Join(dir, "engagements", eng)
	git(t, ed, "add", "-A")
	git(t, ed, "-c", "user.name=alice", "-c", "user.email=a@x", "commit", "-qm", "pushed")
	if err := s.UpdateTitle(eng, ref.Dir, "Blind SQL injection", uAlice); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if want := "---\nid: F-001\ntitle: Blind SQL injection\nauthor: alice\n---\n\n## Description\n\nx\n"; string(b) != want {
		t.Fatalf("file after a title edit:\n%s", b)
	}
}

// A director may push any .gitignore: YARS commits the paths it names even
// when the pattern ignores them (a new template, a new finding).
func TestCommitIgnoredPaths(t *testing.T) {
	s, dir := withEngagement(t)
	os.WriteFile(filepath.Join(dir, ".gitignore"), []byte(".yars/\n*.md\nengagements/*\n"), 0o644)
	git(t, dir, "add", "-f", ".gitignore")
	git(t, dir, "-c", "user.name=dora", "-c", "user.email=d@x", "commit", "-qm", "ignore all")
	if err := s.SaveTemplate("sqli", alice, func(*finding.Finding) (*finding.Finding, error) { return s.NewTemplate("SQLi"), nil }); err != nil {
		t.Fatalf("template save under an ignoring .gitignore: %v", err)
	}
	ed := filepath.Join(dir, "engagements", eng)
	os.WriteFile(filepath.Join(ed, ".gitignore"), []byte("*.md\n"), 0o644)
	git(t, ed, "add", "-f", ".gitignore")
	git(t, ed, "-c", "user.name=dora", "-c", "user.email=d@x", "commit", "-qm", "ignore md")
	if _, err := s.CreateFinding(eng, "SQL injection", alice); err != nil {
		t.Fatalf("new finding under an ignoring .gitignore: %v", err)
	}
}

// Renaming a finding's folder is not a new finding: no finding.created; a
// rename that also edits it is finding.updated.
func TestReceivePushRename(t *testing.T) {
	s, dir := withEngagement(t)
	ref, err := s.CreateFinding(eng, "SQL injection", alice)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddAttachment(eng, ref.Dir, "shot.png", []byte("png"), uAlice); err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	s.OnEvent(rec.add)
	ed := filepath.Join(dir, "engagements", eng)
	s.ReceivePush(eng, uBob, func() {
		git(t, ed, "mv", "findings/"+ref.Dir, "findings/F-001-sqli-renamed")
		git(t, ed, "-c", "user.name=bob", "-c", "user.email=bob@x", "commit", "-qm", "rename")
	})
	if got := rec.kinds(); len(got) != 0 {
		t.Fatalf("events for a pure rename: %v", got)
	}
	s.ReceivePush(eng, uBob, func() {
		git(t, ed, "mv", "findings/F-001-sqli-renamed", "findings/F-001-sqli-login")
		p := filepath.Join(ed, "findings", "F-001-sqli-login", "finding.md")
		b, _ := os.ReadFile(p)
		f, _ := finding.Parse(b)
		f.SetSection("Impact", "Renamed and edited.")
		os.WriteFile(p, f.Bytes(), 0o644)
		git(t, ed, "add", "-A")
		git(t, ed, "-c", "user.name=bob", "-c", "user.email=bob@x", "commit", "-qm", "rename and edit")
	})
	if got := rec.kinds(); !slices.Equal(got, []string{EventUpdated}) {
		t.Fatalf("events for a rename with an edit: %v", got)
	}
	if u := rec.last(EventUpdated); u.Fid != "F-001" || u.Dir != "F-001-sqli-login" || !slices.Equal(u.Changed, []string{"Impact"}) {
		t.Fatalf("updated %+v", u)
	}
}

// A push (commits that land outside the store) emits the events the same
// changes made through YARS would: created for a new finding, updated with
// what changed for an edited one, attributed to the pusher.
func TestReceivePushEvents(t *testing.T) {
	s, dir := withEngagement(t)
	ref, err := s.CreateFinding(eng, "SQL injection", alice)
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	s.OnEvent(rec.add)
	ed := filepath.Join(dir, "engagements", eng)
	s.ReceivePush(eng, uBob, func() {
		p := filepath.Join(ed, "findings", ref.Dir, "finding.md")
		b, _ := os.ReadFile(p)
		f, _ := finding.Parse(b)
		f.SetSection("Impact", "Pushed impact.")
		f.SetMeta("title", "SQL injection in login")
		os.WriteFile(p, f.Bytes(), 0o644)
		nf := finding.New("F-002", "XSS", "bob", s.Config().Sections)
		os.MkdirAll(filepath.Join(ed, "findings", "F-002-xss"), 0o755)
		os.WriteFile(filepath.Join(ed, "findings", "F-002-xss", "finding.md"), nf.Bytes(), 0o644)
		git(t, ed, "add", "-A")
		git(t, ed, "-c", "user.name=bob", "-c", "user.email=bob@x", "commit", "-qm", "push")
	})
	c := rec.last(EventCreated)
	if c.Fid != "F-002" || c.Dir != "F-002-xss" || c.Actor != "bob" || c.Title != "XSS" || c.Eng != eng {
		t.Fatalf("created %+v", c)
	}
	u := rec.last(EventUpdated)
	if u.Fid != "F-001" || u.Actor != "bob" || u.Title != "SQL injection in login" || !slices.Equal(u.Changed, []string{"Title", "Impact"}) {
		t.Fatalf("updated %+v", u)
	}
	if got := rec.kinds(); len(got) != 2 {
		t.Fatalf("kinds %v", got)
	}
	// the HEAD cache follows the push
	if h, _ := s.EngHead(eng); h != git(t, ed, "rev-parse", "HEAD") {
		t.Fatal("stale HEAD after push")
	}
	// a push that changes nothing (rejected) tells nothing
	s.ReceivePush(eng, uBob, func() {})
	if got := rec.kinds(); len(got) != 2 {
		t.Fatalf("kinds after empty push %v", got)
	}
}
