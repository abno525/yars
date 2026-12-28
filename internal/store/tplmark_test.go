package store

import (
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/workflow"
)

// tplLink is TemplateLink of ref as it is now.
func tplLink(t *testing.T, s *Store, ref FindingRef) TemplateLink {
	t.Helper()
	l, err := s.TemplateLink(ref)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// seenRow is the dismissed version stored for ref.
func seenRow(t *testing.T, s *Store, ref FindingRef) db.TemplateSeen {
	t.Helper()
	x, err := s.db.TemplateSeen(ref.EngID, ref.F.Meta.ID)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

// setTplMeta changes a front-matter key of template slug.
func setTplMeta(t *testing.T, s *Store, slug, key string, val any) {
	t.Helper()
	if err := s.SaveTemplate(slug, alice, func(cur *finding.Finding) (*finding.Finding, error) {
		return cur, cur.SetMeta(key, val)
	}); err != nil {
		t.Fatal(err)
	}
}

// What a finding takes from a template is one text: the same for the same
// content, whatever its layout, and another for any other content.
func TestTakes(t *testing.T) {
	const meta = "---\ntitle: X\nseverity: low\n"
	const body = "\n## A\n\none\n\n## B\n\ntwo\n"
	file := func(meta, body string) string { return meta + "---\n" + body }
	for name, c := range map[string]struct {
		a, b string
		same bool
	}{
		"another order of sections": {file(meta, body), file(meta, "\n## B\n\ntwo\n\n## A\n\none\n"), true},
		"CRLF":                      {file(meta, body), strings.ReplaceAll(file(meta, body), "\n", "\r\n"), true},
		"blank lines":               {file(meta, body), file(meta, "\n## A\n\n\none\n\n\n## B\n\ntwo\n\n"), true},
		"a blank section":           {file(meta, body), file(meta, body+"\n## C\n\n"), true},
		"an empty details row":      {file(meta, body), file(meta+"details:\n  Location: \"\"\n", body), true},
		"another title":             {file(meta, body), file("---\ntitle: Y\nseverity: low\n", body), true},
		"assets":                    {file(meta, body), file(meta+"assets:\n  - host: a.example\n", body), true},
		"a severity reason":         {file(meta, body), file(meta+"severity_reason: why\n", body), true},
		"a key of somebody's own":   {file(meta, body), file(meta+"ticket: 7\n", body), true},
		"another order of IDs":      {file(meta+"references: [CWE-79, CWE-89]\n", body), file(meta+"references: [CWE-89, CWE-79]\n", body), true},
		"a section's text":          {file(meta, body), file(meta, "\n## A\n\nuno\n\n## B\n\ntwo\n"), false},
		"a section's name":          {file(meta, body), file(meta, "\n## A\n\none\n\n## C\n\ntwo\n"), false},
		"the texts change places":   {file(meta, body), file(meta, "\n## A\n\ntwo\n\n## B\n\none\n"), false},
		"severity":                  {file(meta, body), file("---\ntitle: X\nseverity: high\n", body), false},
		"severity beside a vector": {file("---\ntitle: X\nseverity: low\ncvss: CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N\n", body),
			file("---\ntitle: X\nseverity: high\ncvss: CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N\n", body), true}, // the finding takes its rating
		"a vector":                   {file(meta, body), file(meta+"cvss: CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N\n", body), false},
		"a reason":                   {file(meta, body), file(meta+"cvss_reasons:\n  AC: rare\n", body), false},
		"a details row":              {file(meta, body), file(meta+"details:\n  Location: /login\n", body), false},
		"a details row, not a cause": {file(meta+"details:\n  Location: x\n", body), file(meta+"details:\n  Cause: x\n", body), false},
		"a reason, not a row":        {file(meta+"details:\n  AC: x\n", body), file(meta+"cvss_reasons:\n  AC: x\n", body), false},
		"an ID":                      {file(meta, body), file(meta+"references: [CWE-79]\n", body), false},
		"a border between two texts": {file(meta, "\n## a\n\nbc\n"), file(meta, "\n## ab\n\nc\n"), false},
	} {
		a, b := parsedOrNil([]byte(c.a)), parsedOrNil([]byte(c.b))
		if a == nil || b == nil {
			t.Fatalf("%s: does not parse", name)
		}
		if same := takes(a) == takes(b); same != c.same {
			t.Errorf("%s: same %v\n%q\n%q", name, same, takes(a), takes(b))
		}
	}
}

// The mark is on when a later version changed something a finding takes.
func TestTemplateUpdated(t *testing.T) {
	for name, c := range map[string]struct {
		change func(t *testing.T, s *Store)
		want   bool
	}{
		"a section": {func(t *testing.T, s *Store) { setTplSection(t, s, "hsts", "Description", "second") }, true},
		"severity":  {func(t *testing.T, s *Store) { setTplMeta(t, s, "hsts", "severity", "high") }, false}, // its vector sets it
		"a reason": {func(t *testing.T, s *Store) {
			setTplMeta(t, s, "hsts", "cvss_reasons", map[string]string{"AC": "rare"})
		}, true},
		"a row":      {func(t *testing.T, s *Store) { setTplMeta(t, s, "hsts", "details", map[string]string{"Cause": "old"}) }, true},
		"an ID":      {func(t *testing.T, s *Store) { setTplMeta(t, s, "hsts", "references", []string{"CWE-319"}) }, true},
		"the title":  {func(t *testing.T, s *Store) { setTplMeta(t, s, "hsts", "title", "No HSTS") }, false},
		"the assets": {func(t *testing.T, s *Store) { setTplMeta(t, s, "hsts", "assets", []map[string]string{{"host": "a"}}) }, false},
		"a rename": {func(t *testing.T, s *Store) {
			if _, err := s.RenameNames("section", map[string]string{"Description": "Summary"}, alice); err != nil {
				t.Fatal(err)
			}
		}, false},
		"a rename and the section": {func(t *testing.T, s *Store) {
			if _, err := s.RenameNames("section", map[string]string{"Description": "Summary"}, alice); err != nil {
				t.Fatal(err)
			}
			setTplSection(t, s, "hsts", "Summary", "second")
		}, true},
		"a blank section": {func(t *testing.T, s *Store) { // a section's own Save writes no blank one
			if err := s.SaveTemplate("hsts", alice, func(cur *finding.Finding) (*finding.Finding, error) {
				cur.SetSection("Vendor note", "")
				return cur, nil
			}); err != nil {
				t.Fatal(err)
			}
		}, false},
		"taken back": {func(t *testing.T, s *Store) {
			setTplSection(t, s, "hsts", "Description", "second")
			setTplSection(t, s, "hsts", "Description", "The server does not send HSTS.")
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := withEngagement(t)
			newTemplate(t, s, "hsts", "HSTS")
			ref := fromTpl(t, s, "hsts")
			if tplLink(t, s, ref).Updated {
				t.Fatal("marked at the version it took")
			}
			c.change(t, s)
			l := tplLink(t, s, ref)
			if !l.Newer() {
				t.Fatalf("no newer version: the case tests nothing: %+v", l)
			}
			if l.Updated != c.want {
				t.Errorf("updated %v", l.Updated)
			}
			if l := tplLink(t, s, linked(t, "hsts", nil)); l.Updated {
				t.Errorf("a finding without a version: %+v", l)
			}
		})
	}
}

// inReview is a finding of alice made from the template hsts, in verification
// with bob's sign-off, once the template has a second version.
func inReview(t *testing.T, s *Store) FindingRef {
	t.Helper()
	newTemplate(t, s, "hsts", "HSTS")
	ref := fromTpl(t, s, "hsts")
	setTplSection(t, s, "hsts", "Description", "second")
	putState(t, s, ref.Dir, db.State{Status: "verification", Reviewers: []db.Reviewer{{Name: "bob", ClearedHash: ref.Full, SignedHash: ref.Full}}})
	if ref = load(t, s, ref.Dir); !slices.Equal(ref.F.Meta.ClearedBy, []string{"bob"}) {
		t.Fatalf("no sign-off to keep: %+v", ref.F.Meta)
	}
	return ref
}

// Dismiss takes the mark off for everybody, until a later version has another
// text than the one dismissed. It writes no file, so the sign-offs stay.
func TestDismissTemplate(t *testing.T) {
	s, dir := withEngagement(t)
	ref := inReview(t, s)
	head := git(t, filepath.Join(dir, "engagements", eng), "rev-parse", "HEAD")
	before := tplLink(t, s, ref)
	if !before.Updated || before.SeenN != 0 || before.SeenCommit != "" {
		t.Fatalf("before: %+v", before)
	}
	seq, err := s.db.SeqFor(eng)
	if err != nil {
		t.Fatal(err)
	}
	var told []Change
	s.OnChange(func(c Change) { told = append(told, c) })
	second := tplVersions(t, s, "hsts")[0].Hash
	if err := s.DismissTemplate(eng, ref.Dir, second, uAlice); err != nil {
		t.Fatal(err)
	}
	if want := []Change{{Eng: eng, Fid: ref.F.Meta.ID, Kind: ChangeState, Seq: seq + 1}}; !slices.Equal(told, want) {
		t.Errorf("events %+v, want %+v", told, want)
	}
	l := tplLink(t, s, ref)
	if l.Updated || l.SeenN != 2 || l.SeenCommit != second || l.SeenBy != "alice" || l.SeenAt == "" {
		t.Errorf("dismissed: %+v", l)
	}
	if l.Key() == before.Key() {
		t.Errorf("an open head does not follow: %s", l.Key())
	}
	now := load(t, s, ref.Dir)
	if now.Full != ref.Full || !slices.Equal(now.F.Meta.ClearedBy, []string{"bob"}) || now.F.Meta.Status != "verification" {
		t.Errorf("the finding: %+v", now.F.Meta)
	}
	if got := git(t, filepath.Join(dir, "engagements", eng), "rev-parse", "HEAD"); got != head {
		t.Errorf("a commit was made: %s", got)
	}
	if ev := events(t, s, ref.Dir); len(ev) != 0 {
		t.Errorf("chat %v", ev)
	}

	setTplSection(t, s, "hsts", "Description", "third")
	if l := tplLink(t, s, ref); !l.Updated || l.SeenN != 2 {
		t.Errorf("another text: %+v", l)
	}
	setTplSection(t, s, "hsts", "Description", "second")
	if l := tplLink(t, s, ref); l.Updated || l.SeenN != 2 || l.NowN != 4 {
		t.Errorf("back to the text dismissed: %+v", l)
	}
	// a rename of the structure is no change since the dismissed one either
	if _, err := s.RenameNames("section", map[string]string{"Description": "Summary"}, alice); err != nil {
		t.Fatal(err)
	}
	if l := tplLink(t, s, load(t, s, ref.Dir)); l.Updated || l.NowN != 5 {
		t.Errorf("after a rename: %+v", l)
	}
}

// A co-author dismisses a version as the author does.
func TestDismissTemplateCoAuthor(t *testing.T) {
	s, _ := withEngagement(t)
	ref := inReview(t, s)
	pen2 := config.User{Username: "pen2", Role: "pentester"}
	withCoAuthors(t, s, ref.Dir, "pen2")
	joins(t, s, eng, "pen2")
	if err := s.DismissTemplate(eng, ref.Dir, tplVersions(t, s, "hsts")[0].Hash, pen2); err != nil {
		t.Fatal(err)
	}
	if got := seenRow(t, s, ref); got.By != "pen2" {
		t.Errorf("the row %+v", got)
	}
}

// A page that is older than the last dismissal does not bring the mark back,
// and the one who dismissed a version first stays.
func TestDismissOlderKeepsNewer(t *testing.T) {
	s, _ := withEngagement(t)
	ref := inReview(t, s)
	setTplSection(t, s, "hsts", "Description", "third")
	vs := tplVersions(t, s, "hsts")
	if err := s.DismissTemplate(eng, ref.Dir, vs[0].Hash, uAlice); err != nil {
		t.Fatal(err)
	}
	want := seenRow(t, s, ref)
	for _, v := range []TemplateVersion{vs[1], vs[0]} {
		if err := s.DismissTemplate(eng, ref.Dir, v.Hash, uDora); err != nil {
			t.Fatal(err)
		}
		if got := seenRow(t, s, ref); got != want || got.Commit != vs[0].Hash || got.By != "alice" {
			t.Errorf("after v%d: %+v, want %+v", v.N, got, want)
		}
	}
	setTplSection(t, s, "hsts", "Description", "fourth")
	if err := s.DismissTemplate(eng, ref.Dir, tplVersions(t, s, "hsts")[0].Hash, uDora); err != nil {
		t.Fatal(err)
	}
	if l := tplLink(t, s, ref); l.SeenN != 4 || l.SeenBy != "dora" || l.Updated {
		t.Errorf("a later one: %+v", l)
	}
}

// A row that names no later version of the finding's template counts for
// nothing, and the next Dismiss writes over it.
func TestDismissedOtherVersionIgnored(t *testing.T) {
	s, _ := withEngagement(t)
	ref := inReview(t, s)
	vs := tplVersions(t, s, "hsts")
	for name, commit := range map[string]string{"the recorded version": vs[1].Hash, "a commit of no version": strings.Repeat("a", 40)} {
		if err := s.db.TxFor(eng, func(tx *db.Tx) error { return tx.SetTemplateSeen(eng, ref.F.Meta.ID, commit, "bob") }); err != nil {
			t.Fatal(err)
		}
		if l := tplLink(t, s, ref); !l.Updated || l.SeenN != 0 || l.SeenCommit != "" || l.SeenBy != "" || l.SeenAt != "" {
			t.Errorf("%s: %+v", name, l)
		}
		if err := s.DismissTemplate(eng, ref.Dir, vs[0].Hash, uAlice); err != nil {
			t.Fatal(err)
		}
		if l := tplLink(t, s, ref); l.Updated || l.SeenN != 2 || l.SeenBy != "alice" {
			t.Errorf("%s, then dismissed: %+v", name, l)
		}
	}
}

// A later version without a file to read (a push deleted it) is not dismissed,
// and a row that names one does not keep the mark off.
func TestDismissDeletedVersion(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	ref := fromTpl(t, s, "hsts")
	dropTemplate(t, s, "hsts")
	newTemplate(t, s, "hsts", "HSTS")
	setTplSection(t, s, "hsts", "Impact", "Traffic can be read.")
	vs := tplVersions(t, s, "hsts")
	if len(vs) != 4 {
		t.Fatalf("%d versions: the deletion is none, and the test tests nothing", len(vs))
	}
	deleted := vs[2].Hash
	if err := s.DismissTemplate(eng, ref.Dir, deleted, uAlice); !errors.Is(err, ErrNotFound) {
		t.Errorf("the deletion dismissed: %v", err)
	}
	if got := seenRow(t, s, ref); got != (db.TemplateSeen{}) {
		t.Errorf("a row was written: %+v", got)
	}
	if err := s.db.TxFor(eng, func(tx *db.Tx) error { return tx.SetTemplateSeen(eng, ref.F.Meta.ID, deleted, "bob") }); err != nil {
		t.Fatal(err)
	}
	if l := tplLink(t, s, ref); !l.Updated {
		t.Errorf("with a row of the deletion: %+v", l)
	}
	if err := s.DismissTemplate(eng, ref.Dir, vs[0].Hash, uAlice); err != nil {
		t.Fatal(err)
	}
	if l := tplLink(t, s, ref); l.Updated || l.SeenN != 4 || l.SeenBy != "alice" {
		t.Errorf("the newest dismissed: %+v", l)
	}
}

func TestDismissTemplateRefused(t *testing.T) {
	s, dir := withEngagement(t)
	ref := inReview(t, s)
	newTemplate(t, s, "xss", "XSS")
	vs := tplVersions(t, s, "hsts")
	refused := func(when string, err error, ok bool) {
		t.Helper()
		if !ok {
			t.Errorf("%s: %v", when, err)
		}
		if n := 0; s.db.QueryRow("SELECT count(*) FROM template_seen").Scan(&n) != nil || n != 0 {
			t.Fatalf("%s: a row was written", when)
		}
	}
	joins(t, s, eng, "carol", "pen2")
	for _, u := range []config.User{uBob, uCarol, {Username: "pen2", Role: "pentester"}} {
		err := s.DismissTemplate(eng, ref.Dir, vs[0].Hash, u)
		refused(u.Username, err, denied(err) && strings.Contains(err.Error(), "only the author, a director or a lead can dismiss a template version"))
	}
	for name, commit := range map[string]string{"the recorded commit": vs[1].Hash, "another template's": tplVersions(t, s, "xss")[0].Hash,
		"no commit id": "HEAD", "none": "", "an unknown one": strings.Repeat("a", 40)} {
		err := s.DismissTemplate(eng, ref.Dir, commit, uAlice)
		refused(name, err, errors.Is(err, ErrNotFound))
	}
	none, err := s.CreateFinding(eng, "No template", alice)
	if err != nil {
		t.Fatal(err)
	}
	err = s.DismissTemplate(eng, none.Dir, vs[0].Hash, uAlice)
	refused("a finding without a template", err, errors.Is(err, ErrNotFound))
	err = s.DismissTemplate(eng, "F-099", vs[0].Hash, uAlice)
	refused("no such finding", err, errors.Is(err, ErrNotFound))

	for _, st := range []db.State{{Status: "complete", ApprovedHash: ref.Full}, {Status: "reported", ApprovedHash: ref.Full}, {Status: "withdrawn", WithdrawnBy: "alice"}} {
		putState(t, s, ref.Dir, st)
		if got := load(t, s, ref.Dir).F.Meta.Status; got != st.Status {
			t.Fatalf("status %s, want %s", got, st.Status)
		}
		err := s.DismissTemplate(eng, ref.Dir, vs[0].Hash, uAlice)
		refused(st.Status+" as the author", err, denied(err))
		err = s.DismissTemplate(eng, ref.Dir, vs[0].Hash, uDora)
		refused(st.Status, err, denied(err) && strings.Contains(err.Error(), "a draft or a finding in verification"))
	}
	putState(t, s, ref.Dir, db.State{Status: "draft"})
	whileComplete(t, s, eng, ref.F.Meta.ID, func() {
		if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{ref.Dir}, "", uDora); err != nil {
			t.Fatal(err)
		}
	})
	err = s.DismissTemplate("rt", ref.F.Meta.ID, vs[0].Hash, uDora)
	refused("a retest's copy", err, denied(err) && strings.Contains(err.Error(), "a draft or a finding in verification"))

	clone := New(s.repo, s.Config(), nil)
	err = clone.DismissTemplate(eng, ref.Dir, vs[0].Hash, uAlice)
	refused("without a database", err, errors.Is(err, ErrNoDB))
	if l := tplLink(t, cloneStore(t, dir), ref); !l.Updated || l.SeenN != 0 {
		t.Errorf("on a clone: %+v", l)
	}
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	err = s.DismissTemplate(eng, ref.Dir, vs[0].Hash, uDora)
	refused("archived", err, errors.Is(err, ErrArchived))
}

// The write asks for the right again: of the account as it is then, not as the
// request found it.
func TestDismissTemplateAsTheAccountIsNow(t *testing.T) {
	s, _ := withEngagement(t)
	ref := inReview(t, s)
	accounts(t, s, []config.User{uAlice, uDora}, "alice")
	newest := tplVersions(t, s, "hsts")[0].Hash
	if err := errors.Join(s.SetAccountRole("dora", "pentester", uAdmin), s.SetAccountDisabled("alice", true, uAdmin)); err != nil {
		t.Fatal(err)
	}
	for _, u := range []config.User{uDora, uAlice} {
		if err := s.DismissTemplate(eng, ref.Dir, newest, u); !denied(err) && !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", u.Username, err)
		}
		if got := seenRow(t, s, ref); got != (db.TemplateSeen{}) {
			t.Fatalf("%s: a row was written: %+v", u.Username, got)
		}
	}
	if err := s.SetAccountDisabled("alice", false, uAdmin); err != nil {
		t.Fatal(err)
	}
	if err := s.DismissTemplate(eng, ref.Dir, newest, uAlice); err != nil {
		t.Errorf("the author, enabled again: %v", err)
	}
}

// In the simple workflow every account may dismiss, on a draft only.
func TestDismissTemplateSimple(t *testing.T) {
	s, _ := newSimpleStore(t)
	newTemplate(t, s, "hsts", "HSTS")
	made, err := s.CreateFindingFrom(eng, "HSTS", "hsts", sAnna.GitAuthor())
	if err != nil {
		t.Fatal(err)
	}
	ref := load(t, s, made.Dir)
	for i, u := range []config.User{sAnna, sBen} {
		setTplSection(t, s, "hsts", "Description", "by "+u.Username)
		if err := s.DismissTemplate(eng, ref.Dir, tplVersions(t, s, "hsts")[0].Hash, u); err != nil {
			t.Fatalf("%s: %v", u.Username, err)
		}
		if l := tplLink(t, s, ref); l.Updated || l.SeenN != i+2 || l.SeenBy != u.Username {
			t.Errorf("%s: %+v", u.Username, l)
		}
	}
	setTplSection(t, s, "hsts", "Description", "the last")
	was := seenRow(t, s, ref)
	putState(t, s, ref.Dir, db.State{Status: "complete", ApprovedHash: ref.Full})
	for _, u := range []config.User{sAnna, sBen} {
		if err := s.DismissTemplate(eng, ref.Dir, tplVersions(t, s, "hsts")[0].Hash, u); !denied(err) {
			t.Errorf("complete as %s: %v", u.Username, err)
		}
	}
	if got := seenRow(t, s, ref); got != was {
		t.Errorf("the row %+v, was %+v", got, was)
	}
}

// What the head asks at every view starts no git process, with a newer
// version and a dismissed one too.
func TestTemplateMarkStartsNoGit(t *testing.T) {
	s, _ := withEngagement(t)
	ref := inReview(t, s)
	if err := s.DismissTemplate(eng, ref.Dir, tplVersions(t, s, "hsts")[0].Hash, uAlice); err != nil {
		t.Fatal(err)
	}
	setTplSection(t, s, "hsts", "Impact", "Traffic can be read.")
	tplLink(t, s, ref)
	before := gitrepo.Spawned()
	if l := tplLink(t, s, ref); !l.Updated || l.SeenN != 2 {
		t.Fatalf("%+v", l)
	}
	if n := gitrepo.Spawned() - before; n != 0 {
		t.Errorf("%d git processes at the second call", n)
	}
}

// OpenForTemplate is the one rule for the mark and for Dismiss.
func TestOpenForTemplate(t *testing.T) {
	want := map[string]bool{"draft": true, "verification": true, "complete": false, "reported": false, workflow.Withdrawn: false}
	got := map[string]bool{}
	for st := range want {
		got[st] = OpenForTemplate(finding.Meta{Status: st})
		if OpenForTemplate(finding.Meta{Status: st, Retest: &finding.Retest{Source: "old/F-001"}}) {
			t.Errorf("a retest's copy, %s", st)
		}
	}
	if !maps.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}
