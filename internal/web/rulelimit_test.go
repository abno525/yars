package web

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// limitedRules has a rule for two engagements and one for all.
const limitedRules = `- id: limited
  level: warning
  target: title
  regex_forbid: 'zebra'
  engagements: [secret-client, acme]
- id: everywhere
  level: warning
  target: title
  regex_forbid: 'zebra'
`

// limitForm is the editor as it posts the pattern rule id, limited to engs.
func limitForm(id, engs string) url.Values {
	return url.Values{"old": {id}, "id": {id}, "kind": {"pattern"}, "level": {"warning"}, "target": {"title"},
		"mode": {"forbid"}, "pattern": {"zebra"}, "engagements": {engs}}
}

// limitField is the field Engagements of the rule editor, with its label and
// the place of its error.
func limitField(t *testing.T, b string) string {
	t.Helper()
	at := strings.Index(b, `<label class="rf">Engagements`)
	if at < 0 {
		t.Fatalf("the editor has no field Engagements:\n%s", between(b, `<form class="panel compact ruleform"`, "</form>"))
	}
	return between(b[at:], "<label", "</label>")
}

// The rule editor sets which engagements a rule runs in: none is every one.
func TestRuleEngagementsField(t *testing.T) {
	e, _ := sightEnv(t, setupSerial(t))
	e.rules(t, limitedRules, nil)
	e.commitRules(t)
	editor := func(id string) string {
		return limitField(t, e.do(t, "dora", "GET", "/admin/rules?edit="+id, nil, nil).Body.String())
	}
	wantAll(t, "the limited rule", editor("limited"), `>Engagements<input class="monoin" name="engagements" value="secret-client, acme" placeholder="All">`)
	wantAll(t, "the other rule", editor("everywhere"), ` name="engagements" value="" placeholder="All">`)
	save := func(form url.Values, code int) string {
		t.Helper()
		rec := e.do(t, "dora", "POST", "/admin/rules/save", form, nil)
		if rec.Code != code {
			t.Fatalf("save %v: %d\n%s", form, rec.Code, between(rec.Body.String(), `<form class="panel compact ruleform"`, "</form>"))
		}
		return rec.Body.String()
	}

	// what it has, in another order: nothing to write (the first save writes
	// the rule as the server does)
	save(limitForm("limited", "secret-client, acme"), http.StatusSeeOther)
	at := e.mainHead(t)
	save(limitForm("limited", "acme, secret-client"), http.StatusSeeOther)
	if e.mainHead(t) != at {
		t.Error("a save that changes nothing made a commit")
	}

	for _, c := range []struct {
		id, typed string
		want      []string
	}{
		{"limited", " acme ", []string{"acme"}},
		{"limited", "acme secret-client,acme", []string{"acme", "secret-client"}},
		{"limited", "", nil},
		{"everywhere", "acme", []string{"acme"}},
	} {
		save(limitForm(c.id, c.typed), http.StatusSeeOther)
		if r := mustRule(t, e, c.id); !slices.Equal(r.Engagements, c.want) {
			t.Errorf("%s with %q: %q", c.id, c.typed, r.Engagements)
		}
	}
	if f := e.ruleFile(t, "style.yaml"); strings.Count(f, "engagements:") != 1 || !strings.Contains(f, "engagements: [acme]") {
		t.Errorf("the file:\n%s", f)
	}
	form := limitForm("fresh", "acme")
	form.Del("old")
	save(form, http.StatusSeeOther)
	if r := mustRule(t, e, "fresh"); !slices.Equal(r.Engagements, []string{"acme"}) {
		t.Errorf("a new rule: %q", r.Engagements)
	}

	// what is no engagement is refused, and what was typed stays
	at = e.mainHead(t)
	for _, c := range []struct{ typed, says string }{
		{"acme, nope", "no engagement nope"},
		{"../acme", "no engagement ../acme"},
	} {
		f := limitField(t, save(limitForm("everywhere", c.typed), http.StatusBadRequest))
		wantAll(t, c.typed, f, ` value="`+c.typed+`"`, ` aria-invalid="true"`, `<span class="ferr" title="`+c.says+`">`+c.says+`</span>`)
	}
	if e.mainHead(t) != at {
		t.Error("a refused save made a commit")
	}

	// a page from before the field was there does not open the rule to all
	form = limitForm("everywhere", "")
	form.Del("engagements")
	form.Set("message", "No zebra")
	save(form, http.StatusSeeOther)
	if r := mustRule(t, e, "everywhere"); r.Message != "No zebra" || !slices.Equal(r.Engagements, []string{"acme"}) {
		t.Errorf("a form without the field: %+v", r)
	}
}

// An engagement that is gone stays in a rule that names it until it is taken
// out of the field.
func TestRuleKeepsGoneEngagement(t *testing.T) {
	e := setupSerial(t)
	e.rules(t, strings.Replace(limitedRules, "secret-client", "gone", 1), nil)
	e.commitRules(t)
	form := limitForm("limited", "gone, acme")
	form.Set("message", "No zebra")
	if rec := e.do(t, "dora", "POST", "/admin/rules/save", form, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("save: %d\n%s", rec.Code, limitField(t, rec.Body.String()))
	}
	if r := mustRule(t, e, "limited"); r.Message != "No zebra" || !slices.Equal(r.Engagements, []string{"gone", "acme"}) {
		t.Errorf("saved as %+v", r)
	}
}

// The editor tells an admin nothing of the engagements they do not see but how
// many there are, and a save keeps those.
func TestRuleEngagementsUnseen(t *testing.T) {
	e, _ := sightEnv(t, setupSerial(t))
	e.rules(t, limitedRules+strings.Replace(limitedRules[:strings.Index(limitedRules, "- id: everywhere")], "limited", "theirs", 1), nil)
	e.commitRules(t)
	setAdminSight(t, e, "off")
	const page = "/admin/rules"
	b := e.do(t, "ann", "GET", page+"?edit=limited", nil, nil).Body.String()
	if strings.Contains(b, "secret-client") {
		t.Error("the page names an engagement ann does not see")
	}
	wantAll(t, "the editor", limitField(t, b), `>Engagements · 1 more<input`, ` value="acme">`)

	want := []string{"secret-client", "acme"}
	for _, c := range []struct {
		typed string
		want  []string
	}{{"acme", want}, {"", want[:1]}, {"acme", want}} {
		if rec := e.do(t, "ann", "POST", page+"/save", limitForm("limited", c.typed), nil); rec.Code != http.StatusSeeOther {
			t.Fatalf("save %q: %d\n%s", c.typed, rec.Code, limitField(t, rec.Body.String()))
		}
		if r := mustRule(t, e, "limited"); !slices.Equal(r.Engagements, c.want) {
			t.Errorf("saved with %q: %q", c.typed, r.Engagements)
		}
	}
	rec := e.do(t, "ann", "POST", page+"/save", limitForm("everywhere", "secret-client"), nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("an engagement ann does not see: %d", rec.Code)
	}
	wantAll(t, "the refusal", limitField(t, rec.Body.String()), ">no engagement secret-client</span>")
	if r := mustRule(t, e, "everywhere"); len(r.Engagements) != 0 {
		t.Errorf("a refused save: %q", r.Engagements)
	}
}
