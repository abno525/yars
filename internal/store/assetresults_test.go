package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// The hash of a list without results is the one from before there were any:
// an editor that was open over an update still saves.
func TestAssetsHashOfOldLists(t *testing.T) {
	for want, list := range map[string][]finding.Asset{
		"ad37f3a4dbad9af4": {{Host: "app.example", URL: "https://app.example/x", Port: "443", Note: "main box"}},
		"884a17d92a8663d2": {{Host: "a.example"}, {URL: "https://b.example/", Note: "fixed"}},
	} {
		if got := AssetsHash(finding.Meta{Assets: list}); got != want {
			t.Errorf("%+v: %s, want %s", list, got, want)
		}
	}
	seen := map[string]bool{}
	for _, a := range []finding.Asset{{Host: "a.example"}, {Host: "a.example", Result: "fixed"}, {Host: "a.example", Result: "not_fixed"}, {Host: "a.example", Note: "fixed"}} {
		h := AssetsHash(finding.Meta{Assets: []finding.Asset{a}})
		if seen[h] {
			t.Errorf("%+v has the hash of another list", a)
		}
		seen[h] = true
	}
}

func TestCleanAssetsResult(t *testing.T) {
	got, err := CleanAssets([]finding.Asset{{Host: "a.example", Result: " fixed "}, {Result: "not_fixed"}, {URL: "https://b.example/", Result: "not_retested"}})
	if err != nil || len(got) != 2 || got[0].Result != "fixed" || got[1].Result != "not_retested" {
		t.Fatalf("%+v %v", got, err)
	}
	_, err = CleanAssets([]finding.Asset{{Host: "a.example", Result: "fixed"}, {Host: "b.example", Result: "maybe"}})
	if !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), "asset 2: retest result must be fixed, partially_fixed, not_fixed, risk_accepted or not_retested") {
		t.Fatalf("err %v", err)
	}
}

// assetRetest copies F-001 of the test engagement, with the assets list, into
// the retest rt.
func assetRetest(t *testing.T, list []finding.Asset) (*Store, string) {
	t.Helper()
	s, dir := srcFixture(t)
	if len(list) > 0 {
		if err := s.UpdateAssets(eng, "F-001-sql-injection", list, "", uDora); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uDora); err != nil {
		t.Fatal(err)
	}
	return s, dir
}

// Only a copy's assets have results: on the server any other finding refuses
// one. A clone does not know the copies, so there the push decides.
func TestAssetResultOnCopiesOnly(t *testing.T) {
	s, dir := assetRetest(t, nil)
	list := []finding.Asset{{Host: "a.example", Result: "fixed"}}
	head := last(t, dir, "%H")
	if err := s.UpdateAssets(eng, "F-002-xss", list, "", alice); !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), "F-002 is not a retest finding") {
		t.Fatalf("no copy: %v", err)
	}
	if last(t, dir, "%H") != head {
		t.Fatal("a refused edit made a commit")
	}
	rec := &recorder{}
	s.OnEvent(rec.add)
	if err := s.UpdateAssets("rt", "F-001-sql-injection", list, "", uAlice); err != nil {
		t.Fatal(err)
	}
	if got := logOf(t, filepath.Join(dir, "engagements", "rt"), "%an|%s"); got != "alice|F-001: edit assets" {
		t.Fatalf("commit %q", got)
	}
	if ref, _ := s.Finding("rt", "F-001-sql-injection"); len(ref.F.Meta.Assets) != 1 || ref.F.Meta.Assets[0].Result != "fixed" || ref.F.Meta.Result() != "" {
		t.Fatalf("stored %+v, overall %q", ref.F.Meta.Assets, ref.F.Meta.Result())
	}
	// an edit of the assets, no result of the finding
	if k := rec.kinds(); len(k) != 1 || k[0] != EventUpdated || strings.Join(rec.last(EventUpdated).Changed, ",") != "Assets" {
		t.Fatalf("events %v", k)
	}
	clone := New(s.repo, s.Config(), nil)
	for e, fd := range map[string]string{eng: "F-002-xss", "rt": "F-001-sql-injection"} {
		if err := clone.UpdateAssets(e, fd, []finding.Asset{{Host: "c.example", Result: "not_fixed"}}, "", alice); err != nil {
			t.Errorf("clone, %s: %v", e, err)
		}
	}
}

// Save all with a copy's asset list as it was read and a changed section: one
// commit, of the section, that leaves the assets as they are.
func TestEditPartsUntouchedAssetResults(t *testing.T) {
	s, dir := assetRetest(t, nil)
	fd := "F-001-sql-injection"
	rt := filepath.Join(dir, "engagements", "rt")
	if err := s.UpdateAssets("rt", fd, []finding.Asset{{Host: "a.example", Result: "fixed"}, {Host: "b.example", Result: "not_fixed"}}, "", uAlice); err != nil {
		t.Fatal(err)
	}
	ref, err := s.Finding("rt", fd)
	if err != nil || len(ref.F.Meta.Assets) != 2 {
		t.Fatalf("%+v %v", ref.F.Meta.Assets, err)
	}
	head := git(t, rt, "rev-parse", "HEAD")
	impact, _ := ref.F.Section("Impact")
	same := AssetsEdit{Rows: ref.F.Meta.Assets, Base: AssetsHash(ref.F.Meta)}
	if err := s.EditParts("rt", fd, []Part{same, SectionEdit{Name: "Impact", Body: "Database read", Base: BodyHash(impact)}}, uAlice); err != nil {
		t.Fatal(err)
	}
	if n, msg := git(t, rt, "rev-list", "--count", head+"..HEAD"), logOf(t, rt, "%s"); n != "1" || msg != "F-001: edit Impact" {
		t.Fatalf("%s commits, the last %q", n, msg)
	}
	if now, _ := s.Finding("rt", fd); now.F.RawMeta() != ref.F.RawMeta() {
		t.Fatalf("front matter:\n%s", now.F.RawMeta())
	}
	// written over a list that changed since, and as it is stored: no refusal
	if err := s.EditParts("rt", fd, []Part{AssetsEdit{Rows: ref.F.Meta.Assets, Base: "old"}}, uAlice); err != nil {
		t.Fatalf("the stored list over an old base: %v", err)
	}
}

// A retest of a retest starts without the results of the assets too. The
// first copy keeps its own, and a list without any is copied as it is.
func TestRetestDropsAssetResults(t *testing.T) {
	s, dir := assetRetest(t, []finding.Asset{{Host: "a.example"}, {Host: "b.example", Note: "n"}})
	fd := "F-001-sql-injection"
	file := func(e string) string {
		b, err := os.ReadFile(filepath.Join(dir, "engagements", e, "findings", fd, "finding.md"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if file("rt") != file(eng) {
		t.Fatalf("not copied as it is:\n%s", file("rt"))
	}
	if err := errors.Join(s.UpdateAssets("rt", fd, []finding.Asset{{Host: "a.example", Result: "fixed"}, {Host: "b.example", Note: "n", Result: "not_fixed"}}, "", uDora),
		s.SetRetestResult("rt", fd, "partially_fixed", uDora)); err != nil {
		t.Fatal(err)
	}
	approve(t, s, "rt", fd)
	if err := s.CreateRetest(Engagement{ID: "rt2", Name: "RT2"}, "rt", []string{fd}, "", uDora); err != nil {
		t.Fatal(err)
	}
	ref, _ := s.Finding("rt2", fd)
	if as := ref.F.Meta.Assets; len(as) != 2 || as[0] != (finding.Asset{Host: "a.example"}) || as[1] != (finding.Asset{Host: "b.example", Note: "n"}) {
		t.Fatalf("second copy %+v", as)
	}
	if ref, _ := s.Finding("rt", fd); ref.F.Meta.Assets[0].Result != "fixed" || ref.F.Meta.Assets[1].Result != "not_fixed" {
		t.Fatalf("first copy %+v", ref.F.Meta.Assets)
	}
}

// A merge brings the results of the assets it adds into a copy, and none into
// a finding that is no copy. The target's own rows stay.
func TestMergeAssetResults(t *testing.T) {
	s, dir := srcFixture(t)
	approve(t, s, eng, "F-002-xss")
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection", "F-002-xss"}, "", uDora); err != nil {
		t.Fatal(err)
	}
	own, err := s.CreateFinding("rt", "New here", alice)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(
		s.UpdateAssets("rt", "F-001-sql-injection", []finding.Asset{{Host: "a.example", Result: "fixed"}}, "", uDora),
		s.UpdateAssets("rt", "F-002-xss", []finding.Asset{{Host: "A.example", Result: "not_fixed"}, {Host: "b.example", Result: "not_fixed"}}, "", uDora),
		s.Merge("rt", "F-002-xss", "F-001-sql-injection", uDora)); err != nil {
		t.Fatal(err)
	}
	ref, _ := s.Finding("rt", "F-001-sql-injection")
	if as := ref.F.Meta.Assets; len(as) != 2 || as[0] != (finding.Asset{Host: "a.example", Result: "fixed"}) || as[1] != (finding.Asset{Host: "b.example", Result: "not_fixed"}) {
		t.Fatalf("into a copy: %+v", as)
	}
	if err := s.Merge("rt", "F-001-sql-injection", own.Dir, uDora); err != nil {
		t.Fatal(err)
	}
	ref, _ = s.Finding("rt", own.Dir)
	if as := ref.F.Meta.Assets; len(as) != 2 || as[0].Result != "" || as[1].Result != "" {
		t.Fatalf("into a finding that is no copy: %+v", as)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "engagements", "rt", "findings", own.Dir, "finding.md")); strings.Contains(string(b), "result:") {
		t.Fatalf("file:\n%s", b)
	}
}

// A result on an asset is an edit of the text: it takes the sign-offs of a
// finding in verification, and a director's keeps a complete one complete.
func TestAssetResultAndApproval(t *testing.T) {
	s, _ := assetRetest(t, []finding.Asset{{Host: "a.example"}})
	fd := "F-001-sql-injection"
	if err := errors.Join(s.SetRetestResult("rt", fd, "fixed", uDora), s.SetReviewers("rt", fd, []string{"bob"}, uDora),
		s.Transition("rt", fd, workflow.Submit, "", uAlice), s.Transition("rt", fd, workflow.Clear, "", uBob)); err != nil {
		t.Fatal(err)
	}
	set := func(result string) finding.Meta {
		t.Helper()
		if err := s.UpdateAssets("rt", fd, []finding.Asset{{Host: "a.example", Result: result}}, "", uDora); err != nil {
			t.Fatal(err)
		}
		ref, _ := s.Finding("rt", fd)
		return ref.F.Meta
	}
	if m := set("fixed"); m.Status != "verification" || len(m.ClearedBy) != 0 {
		t.Fatalf("in verification: %s, signed off by %v", m.Status, m.ClearedBy)
	}
	if err := errors.Join(s.Transition("rt", fd, workflow.Clear, "", uBob), s.Transition("rt", fd, workflow.Approve, "", uDora)); err != nil {
		t.Fatal(err)
	}
	if m := set("not_fixed"); m.Status != "complete" || m.Assets[0].Result != "not_fixed" {
		t.Fatalf("complete: %s, %+v", m.Status, m.Assets)
	}
}
