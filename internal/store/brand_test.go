package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A director picks the engagement's brand in its Settings: the brand key of
// engagement.yaml, with one commit each time. The file keeps its comments and
// its other keys, and a save of another value keeps the brand.
func TestUpdateEngagementBrand(t *testing.T) {
	s, dir := withEngagement(t)
	const hand = "# kept by the delivery team\nclient: ACME Corp # billed monthly\nscope:\n    - app.example\ntype: pentest\nname: ACME web\n"
	pushEngagementYAML(t, s, dir, hand)
	save := func(change func(e *Engagement)) {
		t.Helper()
		head := last(t, dir, "%H")
		e, err := s.Engagement(eng)
		if err != nil {
			t.Fatal(err)
		}
		change(&e)
		if err := s.UpdateEngagement(e, uDora); err != nil {
			t.Fatal(err)
		}
		if got := last(t, dir, "%P|%an|%s"); got != head+"|dora|engagement "+eng+": settings" {
			t.Fatalf("not one commit: %s", got)
		}
	}
	check := func(what, want string) {
		t.Helper()
		if got := engFile(t, dir); got != want {
			t.Fatalf("%s:\n%s\nwant:\n%s", what, got, want)
		}
	}
	save(func(e *Engagement) { e.Brand = "acme" })
	check("set", hand+"brand: acme\n")
	save(func(e *Engagement) { e.Brand = "other-2" })
	check("changed", hand+"brand: other-2\n")
	if e, err := s.Engagement(eng); err != nil || e.Brand != "other-2" {
		t.Fatalf("read back: %+v %v", e, err)
	}
	renamed := strings.Replace(hand, "name: ACME web", "name: ACME portal", 1)
	save(func(e *Engagement) { e.Name = "ACME portal" })
	check("another value saved", renamed+"brand: other-2\n")

	e, err := s.Engagement(eng)
	if err != nil {
		t.Fatal(err)
	}
	e.Brand = "acme"
	if err := s.UpdateEngagement(e, uAlice); !denied(err) {
		t.Fatalf("a pentester: %v", err)
	}
	save(func(e *Engagement) { e.Brand = "" })
	check("taken away", renamed)
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateEngagement(e, uDora); !errors.Is(err, ErrArchived) {
		t.Fatalf("an archived engagement: %v", err)
	}
	check("after the refusals", renamed)
}

// A brand is named by its id. An engagement.yaml from before there were
// brands may hold any value there: it can still be edited, and keeps the key
// until someone picks a brand.
func TestBrandShape(t *testing.T) {
	const refusal = "brand must be the id of a brand (lowercase letters, digits, - and _)"
	s, dir := withEngagement(t)
	e, err := s.Engagement(eng)
	if err != nil {
		t.Fatal(err)
	}
	before := engFile(t, dir)
	for _, id := range []string{"ACME", "a/b", "..", "-x", "a b", strings.Repeat("a", 41)} {
		e.Brand = id
		if err := s.UpdateEngagement(e, uDora); !errors.Is(err, ErrInvalidValue) || !strings.HasSuffix(err.Error(), ": "+refusal) {
			t.Errorf("%q: %v", id, err)
		}
	}
	if got := engFile(t, dir); got != before {
		t.Fatalf("a refused brand changed the file:\n%s", got)
	}

	const old = "name: ACME web\ntype: pentest\nbrand: ACME\n"
	pushEngagementYAML(t, s, dir, old)
	if e, err = s.Engagement(eng); err != nil || e.Brand != "ACME" {
		t.Fatalf("an old file: %+v %v", e, err)
	}
	e.Name = "ACME portal"
	if err := s.UpdateEngagement(e, uDora); err != nil {
		t.Fatalf("a new name where the brand is no id: %v", err)
	}
	if got := engFile(t, dir); got != strings.Replace(old, "ACME web", "ACME portal", 1) {
		t.Fatalf("the key was not kept:\n%s", got)
	}
	e.Brand = "Acme"
	if err := s.UpdateEngagement(e, uDora); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("another value that is no id: %v", err)
	}
	e.Brand = "acme"
	if err := s.UpdateEngagement(e, uDora); err != nil || !strings.HasSuffix(engFile(t, dir), "\nbrand: acme\n") {
		t.Fatalf("a brand picked there: %v\n%s", err, engFile(t, dir))
	}
}

// A retest is a report to the same client by the same firm: it takes its
// source's brand when it is made, as it is written there.
func TestRetestTakesTheBrand(t *testing.T) {
	s, dir := srcFixture(t)
	for id, brand := range map[string]string{"rt": "acme", "rt2": "", "rt3": "ACME"} {
		text := "name: ACME web\ntype: pentest\n"
		if brand != "" {
			text += "brand: " + brand + "\n"
		}
		pushEngagementYAML(t, s, dir, text)
		if err := s.CreateRetest(Engagement{ID: id, Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uDora); err != nil {
			t.Fatalf("a retest where the brand is %q: %v", brand, err)
		}
		if e, err := s.Engagement(id); err != nil || e.Brand != brand {
			t.Errorf("the retest of brand %q: %+v %v", brand, e, err)
		}
		if b, _ := os.ReadFile(filepath.Join(dir, "engagements", id, "engagement.yaml")); strings.Contains(string(b), "brand:") != (brand != "") {
			t.Errorf("the retest's file:\n%s", b)
		}
	}
}

// BrandUse names each engagement whose engagement.yaml names the brand, an
// archived one too. One that cannot be read may name it: an error.
func TestBrandUse(t *testing.T) {
	s, dir := withEngagement(t)
	for _, e := range []Engagement{{ID: "beta", Name: "Beta", Brand: "other"}, {ID: "gamma", Name: "Gamma", Brand: "acme"}} {
		if err := s.CreateEngagement(e, alice); err != nil {
			t.Fatal(err)
		}
	}
	pushEngagementYAML(t, s, dir, "name: ACME web\ntype: pentest\nbrand: acme\n")
	if err := s.Archive("gamma", uDora); err != nil {
		t.Fatal(err)
	}
	// a folder without an engagement.yaml is no engagement
	if err := os.MkdirAll(filepath.Join(dir, "engagements", "loose"), 0o700); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"acme": eng + " gamma", "other": "beta", "gone": "", "default": ""} {
		if got, err := s.BrandUse(id); err != nil || strings.Join(got, " ") != want {
			t.Errorf("%s: %v %v, want %s", id, got, err, want)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "engagements", "beta", "engagement.yaml"), []byte("name: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := s.BrandUse("acme"); got != nil || !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), "engagement beta: ") {
		t.Fatalf("an engagement.yaml that does not read: %v %v", got, err)
	}
}
