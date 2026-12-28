package web

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/store"
)

const (
	// vec31UI has a value 4.0 has no word for (UI:R) and Scope
	vec31UI     = "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:C/C:H/I:L/A:N"
	versionNow4 = "CVSS version changed to 4.0"
)

// teamIn sets the team's CVSS version, with its usual values.
func teamIn(e *env, version string) {
	c := e.srv.conf()
	c.CVSS = config.CVSSConfig{Version: version, Standard: config.DefaultStandard(version)}
	e.srv.Store.SetConfig(c)
}

// on40 is a server in 4.0 whose finding has vec31UI, with reasons of AC and C.
func on40(t *testing.T) *env {
	t.Helper()
	e := setup(t)
	if err := e.srv.Store.UpdateCVSS("acme", fdir, vec31UI, map[string]string{"AC": "needs a race", "C": "the stored words"}, "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	teamIn(e, "4.0")
	return e
}

// hasSwitch reports whether the calculator b lets one pick the version.
func hasSwitch(b string) bool { return strings.Contains(b, "verseg") }

// The calculator of a 3.1 vector on a server in 4.0 has a switch. It carries
// what means the same in 4.0, the rest is to be picked, and Save writes the 4.0
// vector.
func TestSwitchTo40(t *testing.T) {
	for user, mk := range map[string]func(*testing.T) *env{"alice": setup, "anna": setupSimple} {
		e := mk(t)
		if err := e.srv.Store.UpdateCVSS("acme", fdir, vec31UI, map[string]string{"AC": "needs a race", "C": "the stored words"}, "", e.authorOf(config.User{Username: user})); err != nil {
			t.Fatal(err)
		}
		teamIn(e, "4.0")
		file, before := e.meta(t), e.commits(t)
		post := func(path string, form url.Values, status int) string {
			t.Helper()
			rec := e.do(t, user, "POST", fshort+path, form, hxReq)
			if rec.Code != status {
				t.Fatalf("%s, %s: %d, want %d\n%s", user, path, rec.Code, status, rec.Body.String())
			}
			return rec.Body.String()
		}

		b := e.do(t, user, "GET", fshort+"/cvss/edit", nil, hxReq).Body.String()
		wantVersion(t, "opened", b, "3.1", vec31UI)
		if !hasSwitch(b) || strings.Contains(cvssFormTag(t, b), "data-unsaved") {
			t.Fatalf("%s: no switch, or unsaved as opened:\n%s", user, b)
		}

		b = post("/cvss/calc", with(editorForm(b), "to", "4.0"), 200)
		wantVersion(t, "switched", b, "4.0", "CVSS:4.0/AV:N/AC:H/PR:L/VC:H/VI:L/VA:N")
		if form := editorForm(b); form.Get("reason_AC") != "needs a race" || strings.Contains(b, "the stored words") || !strings.Contains(b, ` aria-keyshortcuts="Control+S" disabled>Save</button>`) ||
			!hasSwitch(b) || !strings.Contains(cvssFormTag(t, b), "data-unsaved") || strings.Contains(b, "data-pstate title=") {
			t.Fatalf("%s: switched:\n%s", user, b)
		}
		form := editorForm(b)
		if b := post("/cvss", form, http.StatusBadRequest); !strings.Contains(b, "All 11 base metrics required") {
			t.Errorf("%s: saved too early:\n%s", user, b)
		}
		if e.meta(t) != file || e.commits(t) != before {
			t.Fatalf("%s: written before a Save:\n%s", user, e.meta(t))
		}

		form = editorForm(post("/cvss/calc", with(form, "AT", "N", "UI", "A", "SC", "N", "SI", "N", "SA", "N"), 200))
		post("/cvss", form, 200)
		const want = "CVSS:4.0/AV:N/AC:H/AT:N/PR:L/UI:A/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N"
		ref, err := e.srv.Store.Finding("acme", fdir)
		if err != nil {
			t.Fatal(err)
		}
		if m := ref.F.Meta; m.CVSS != want || m.Severity != cvss.Derive(want, "") || len(m.CVSSReasons) != 1 || m.CVSSReasons["AC"] != "needs a race" || e.commits(t) != before+1 {
			t.Fatalf("%s: saved %+v in %d commits", user, m, e.commits(t)-before)
		}
		if b := e.do(t, user, "GET", fshort+"/cvss/edit", nil, hxReq).Body.String(); hasSwitch(b) {
			t.Errorf("%s: a switch on a vector of the team's version", user)
		}
	}
}

// The switch takes what is picked and typed now along, there and back.
func TestSwitchKeepsTyped(t *testing.T) {
	e := on40(t)
	form := with(e.opened(t, "alice", "/cvss/edit"), "AV", "A", "reason_C", "reads every table")
	b := e.calc(t, with(form, "to", "4.0"))
	wantVersion(t, "switched", b, "4.0", "CVSS:4.0/AV:A/AC:H/PR:L/VC:H/VI:L/VA:N")
	now := editorForm(b)
	if now.Get("reason_VC") != "reads every table" {
		t.Fatalf("her words: %v", now)
	}
	b = e.calc(t, with(now, "to", "3.1"))
	wantVersion(t, "back", b, "3.1", strings.Replace(vec31UI, "AV:N", "AV:A", 1))
	if now := editorForm(b); now.Get("reason_C") != "reads every table" || now.Has("reason_VC") || now.Get("reason_AC") != "needs a race" {
		t.Fatalf("her words back: %v", now)
	}
	// there and back with nothing typed is no change
	b = e.calc(t, with(editorForm(e.calc(t, with(e.opened(t, "alice", "/cvss/edit"), "to", "4.0"))), "to", "3.1"))
	if editorForm(b).Get("reason_C") != "the stored words" || strings.Contains(cvssFormTag(t, b), "data-unsaved") {
		t.Fatalf("there and back:\n%s", b)
	}
}

// What means nothing in the other version is there again on the way back: a
// pick, its reason, and a severity picked over the rating.
func TestSwitchBackKeepsWork(t *testing.T) {
	e := on40(t)
	to := func(b, version string, kv ...string) string {
		t.Helper()
		return e.calc(t, with(with(editorForm(b), kv...), "to", version))
	}
	open := e.do(t, "alice", "GET", fshort+"/cvss/edit", nil, hxReq).Body.String()

	// Scope, and User Interaction that 4.0 has two words for
	b := to(open, "4.0", "S", "U", "reason_S", "one <host>\r\nonly")
	wantVersion(t, "switched", b, "4.0", "CVSS:4.0/AV:N/AC:H/PR:L/VC:H/VI:L/VA:N")
	if strings.Contains(b, `<textarea name="reason_S"`) || editorForm(b).Has("S") {
		t.Fatalf("Scope in 4.0:\n%s", b)
	}
	back := strings.Replace(vec31UI, "S:C", "S:U", 1)
	b3 := to(b, "3.1")
	wantVersion(t, "back", b3, "3.1", back)
	if got := boxText(editorForm(b3).Get("reason_S")); got != "one <host>\nonly" || !strings.Contains(b3, `<textarea name="reason_S"`) {
		t.Fatalf("the reason of S: %q", got)
	}

	// the metrics of 4.0 alone, there and back twice, over a pick on the way
	b = to(to(b, "4.0", "AT", "P", "UI", "P", "SC", "H", "SI", "L", "SA", "L", "reason_SC", "the backup"), "3.1", "AC", "L")
	wantVersion(t, "3.1 again", b, "3.1", strings.Replace(back, "AC:H", "AC:L", 1))
	b = to(b, "4.0")
	const all = "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:P/VC:H/VI:L/VA:N/SC:H/SI:L/SA:L"
	wantVersion(t, "4.0 again", b, "4.0", all)
	if got := editorForm(b).Get("reason_SC"); got != "the backup" {
		t.Fatalf("the reason of SC: %q", got)
	}
	// UI:N means the same in both: a pick made since goes before the one left
	b = to(to(b, "3.1", "UI", "N"), "4.0")
	wantVersion(t, "None on the way", b, "4.0", strings.Replace(all, "UI:P", "UI:N", 1))

	// nothing of the version left is written
	e.saved(t, "in 4.0", with(editorForm(b)), "set CVSS "+scoreOf(t, strings.Replace(all, "UI:P", "UI:N", 1)))
	if m := e.meta(t); !strings.Contains(m, "SC: the backup") || strings.Contains(m, "host") || strings.Contains(m, "kept") {
		t.Fatalf("saved:\n%s", m)
	}
}

// User Interaction has values the other version has no word for, and None in
// both. Where the stored vector fills None in at a look at the other version,
// that is not the user's pick: the way back has theirs, with its reason. A
// value they pick there goes before it.
func TestSwitchBackKeepsUserInteraction(t *testing.T) {
	const (
		vec31 = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
		vec40 = "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
		words = "A victim has to open the link."
	)
	for _, c := range []struct {
		team, other string // the version it is picked in, and the stored vector's
		stored, all string // all: the vector picked, with the UI of stored
		picks       []string
		rest        []string
	}{
		{"4.0", "3.1", vec31, vec40, []string{"A", "P"}, []string{"AT", "N", "SC", "N", "SI", "N", "SA", "N"}},
		{"3.1", "4.0", vec40, vec31, []string{"R"}, []string{"S", "U"}},
	} {
		for _, ui := range c.picks {
			e := setup(t)
			teamIn(e, c.other)
			if err := e.srv.Store.UpdateCVSS("acme", fdir, c.stored, nil, "", e.authorOf(wAlice)); err != nil {
				t.Fatal(err)
			}
			teamIn(e, c.team)
			want := strings.Replace(c.all, "UI:N", "UI:"+ui, 1)
			what := func(s string) string { return "UI:" + ui + ", " + s }

			b := e.calc(t, with(e.opened(t, "alice", "/cvss/edit"), "to", c.team))
			b = e.calc(t, with(editorForm(b), append(c.rest, "UI", ui)...))
			picked := with(editorForm(b), "reason_UI", words)
			look := e.calc(t, with(picked, "to", c.other))
			wantVersion(t, what("a look"), look, c.other, c.stored)
			// a pick beside it draws the look again
			look = e.calc(t, with(editorForm(look), "AV", "A"))
			look = e.calc(t, with(editorForm(look), "AV", "N"))

			// twice, as a comparison goes
			b = e.calc(t, with(editorForm(look), "to", c.team))
			wantVersion(t, what("back"), b, c.team, want)
			b = e.calc(t, with(editorForm(e.calc(t, with(editorForm(b), "to", c.other))), "to", c.team))
			wantVersion(t, what("back again"), b, c.team, want)
			if got := editorForm(b).Get("reason_UI"); got != words {
				t.Errorf("%s: the reason %q", what("back again"), got)
			}
			e.saved(t, what("saved"), editorForm(b), "set CVSS "+scoreOf(t, want))
			if m := e.meta(t); !strings.Contains(m, "\ncvss: "+want+"\n") || !strings.Contains(m, "UI: "+words) || strings.Contains(m, "kept") {
				t.Errorf("%s:\n%s", what("saved"), m)
			}
		}
	}

	// Required in 3.1 has no word in 4.0, None has: picked there it stays
	e := setup(t)
	teamIn(e, "3.1")
	if err := e.srv.Store.UpdateCVSS("acme", fdir, strings.Replace(vec31, "UI:N", "UI:R", 1), nil, "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	teamIn(e, "4.0")
	b := e.calc(t, with(e.opened(t, "alice", "/cvss/edit"), "to", "4.0"))
	b = e.calc(t, with(editorForm(b), "AT", "N", "UI", "A", "SC", "N", "SI", "N", "SA", "N"))
	b = e.calc(t, with(editorForm(b), "to", "3.1"))
	wantVersion(t, "stored Required, a look", b, "3.1", strings.Replace(vec31, "UI:N", "UI:R", 1))
	b = e.calc(t, with(editorForm(e.calc(t, with(editorForm(b), "UI", "N"))), "to", "4.0"))
	wantVersion(t, "None picked on the way", b, "4.0", vec40)
}

// None that the user pasted or picked at the look is theirs, also where the
// switch had filled in the same: the way back has it. A paste that cannot be
// read changes nothing.
func TestSwitchBackKeepsNoneOfTheLook(t *testing.T) {
	const (
		vec31 = "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:L"
		vec40 = "CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N"
	)
	for _, c := range []struct {
		team, other string // the version it is picked in, and the stored vector's
		all, paste  string // a vector of each
		ui, uiOther string // a User Interaction of each that the other has no word for
		rest        []string
	}{
		{"4.0", "3.1", vec40, vec31, "A", "R", []string{"AT", "N", "SC", "N", "SI", "N", "SA", "N"}},
		{"3.1", "4.0", vec31, vec40, "R", "P", []string{"S", "U"}},
	} {
		e := setup(t)
		teamIn(e, c.other)
		if err := e.srv.Store.UpdateCVSS("acme", fdir, strings.Replace(c.paste, "AV:L", "AV:N", 1), nil, "", e.authorOf(wAlice)); err != nil {
			t.Fatal(err)
		}
		teamIn(e, c.team)
		b := e.calc(t, with(e.opened(t, "alice", "/cvss/edit"), "to", c.team))
		b = e.calc(t, with(editorForm(b), append(c.rest, "UI", c.ui)...))
		look := e.calc(t, with(editorForm(b), "to", c.other))
		wantVersion(t, c.other+", a look", look, c.other, strings.Replace(c.paste, "AV:L", "AV:N", 1))

		for _, way := range []struct {
			what   string
			steps  [][]string
			av, ui string // what the way back has
		}{
			{"pasted", [][]string{{"paste", c.paste}, {"to", c.team}}, "L", "N"},
			{"pasted, and the switch without Apply", [][]string{{"paste", c.paste, "to", c.team}}, "L", "N"},
			{"another value, then None", [][]string{{"UI", c.uiOther}, {"UI", "N"}, {"to", c.team}}, "N", "N"},
			{"a paste refused", [][]string{{"paste", c.paste + "/XX:Y"}, {"to", c.team}}, "N", c.ui},
		} {
			b := look
			for _, step := range way.steps {
				b = e.calc(t, with(editorForm(b), step...))
			}
			want := strings.NewReplacer("AV:L", "AV:"+way.av, "UI:N", "UI:"+way.ui).Replace(c.all)
			if form := editorForm(b); form.Get("version") != c.team || form.Get("UI") != way.ui || !strings.Contains(b, `<code class="vector" title="`+want+`">`) {
				t.Errorf("%s at a look at %s: back in %s with UI:%s, want %s", way.what, c.other, form.Get("version"), form.Get("UI"), want)
			}
		}
	}
}

// The severity picked over the rating comes back with the version it was
// picked in. The stored one, untouched, does not count as picked.
func TestSwitchBackKeepsSeverity(t *testing.T) {
	e := on40(t)
	rating := cvss.Derive(vec31UI, "")
	sev := notRating(vec31UI)
	form := with(e.opened(t, "alice", "/cvss/edit"), "severity", sev, "reason_severity", "lab host")
	there := editorForm(e.calc(t, with(form, "to", "4.0")))
	if there.Has("severity") {
		t.Fatalf("a severity without a rating: %v", there)
	}
	back := e.calc(t, with(there, "to", "3.1"))
	wantSevRow(t, "back", back, sev, true, "lab host")
	e.saved(t, "back", editorForm(back), "override severity "+sev)
	e.wantSeverity(t, "saved", sev, "lab host")

	// the rating picked over the stored override, which it ends
	back = e.calc(t, with(editorForm(e.calc(t, with(e.opened(t, "alice", "/cvss/edit"), "severity", rating, "to", "4.0"))), "to", "3.1"))
	if got := editorForm(back).Get("severity"); got != rating {
		t.Fatalf("the rating picked: %q, want %q", got, rating)
	}

	// untouched, a colleague's new override shows
	there = editorForm(e.calc(t, with(e.opened(t, "alice", "/cvss/edit"), "to", "4.0")))
	other := config.RatingSeverities[0]
	for _, s := range config.RatingSeverities {
		if s != rating && s != sev {
			other = s
		}
	}
	e.setSeverity(t, wBob, other, "bob: lab")
	wantSevRow(t, "bob's", e.calc(t, with(there, "to", "3.1")), other, true, "bob: lab")
}

// Work left in the other version is unsaved: Cancel asks, and the draft has
// it. A Save with a paste does not write what was left, which nobody sees.
func TestSwitchLeftWorkIsUnsaved(t *testing.T) {
	e := on40(t)
	there := e.calc(t, with(e.opened(t, "alice", "/cvss/edit"), "to", "4.0"))
	b := e.calc(t, with(editorForm(there), "SC", "H", "reason_SC", "the backup", "to", "3.1"))
	wantVersion(t, "back", b, "3.1", vec31UI)
	if !strings.Contains(cvssFormTag(t, b), "data-unsaved") {
		t.Fatalf("not unsaved:\n%s", cvssFormTag(t, b))
	}
	draft := draftOf(t, b, fshort+"/cvss")
	for _, m := range cvss.MetricsOf("3.1") { // the script takes the picked buttons too
		draft.Set(m.Key, editorForm(b).Get(m.Key))
	}
	again := editorForm(e.calc(t, with(editorForm(e.calc(t, with(draft, "op", "draw"))), "to", "4.0")))
	if again.Get("SC") != "H" || again.Get("reason_SC") != "the backup" {
		t.Fatalf("restored: %v", again)
	}

	form := editorForm(e.calc(t, with(e.opened(t, "alice", "/cvss/edit"), "S", "U", "reason_S", "one host", "to", "4.0")))
	e.saved(t, "a 3.1 paste", with(form, "paste", strings.Replace(vec31UI, "AV:N", "AV:A", 1)), "set CVSS "+scoreOf(t, strings.Replace(vec31UI, "AV:N", "AV:A", 1)))
	if strings.Contains(e.meta(t), "one host") {
		t.Fatalf("words nobody saw are saved:\n%s", e.meta(t))
	}
}

// A Save in the other version takes the stored reasons of C, I, A and S away:
// one a colleague wrote since the calculator was opened is a conflict first.
func TestSwitchKeepsColleaguesReason(t *testing.T) {
	for _, key := range []string{"C", "S"} { // S has no reason when she opens it
		e := on40(t)
		form := editorForm(e.calc(t, with(e.opened(t, "alice", "/cvss/edit"), "to", "4.0")))
		if _, err := e.srv.Store.UpdateCVSSRows("acme", fdir, store.CVSSChange{Reasons: map[string]string{key: "bob: new words"}}, e.authorOf(wBob)); err != nil {
			t.Fatal(err)
		}
		form = editorForm(e.calc(t, with(form, "AT", "N", "UI", "A", "SC", "N", "SI", "N", "SA", "N")))
		b := e.refused(t, "over bob's reason of "+key, form, http.StatusConflict, conflictText)
		if !strings.Contains(e.meta(t), key+": 'bob: new words'") {
			t.Fatalf("bob's words:\n%s", e.meta(t))
		}
		const want = "CVSS:4.0/AV:N/AC:H/AT:N/PR:L/UI:A/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N"
		wantVersion(t, "drawn again", b, "4.0", want)
		e.saved(t, "told of it", editorForm(b), "set CVSS "+scoreOf(t, want))
	}
}

// The same in one version, where the changed metric had no box to send.
func TestPickKeepsColleaguesReason(t *testing.T) {
	e := setup(t)
	e.rated(t)
	form := e.opened(t, "alice", "/cvss/edit")
	if _, err := e.srv.Store.UpdateCVSSRows("acme", fdir, store.CVSSChange{Reasons: map[string]string{"PR": "bob: no login"}}, e.authorOf(wBob)); err != nil {
		t.Fatal(err)
	}
	form = with(form, "PR", "L")
	form.Del("reason_PR")
	e.refused(t, "over bob's reason", form, http.StatusConflict, conflictText)
}

// Cancel after the switch leaves the 3.1 vector.
func TestSwitchCancel(t *testing.T) {
	e := on40(t)
	file, before := e.meta(t), e.commits(t)
	e.calc(t, with(e.opened(t, "alice", "/cvss/edit"), "to", "4.0"))
	b := e.do(t, "alice", "GET", fshort+"/cvss", nil, hxReq).Body.String()
	wantAll(t, "the panel", b, `<h2 id="s-cvss">CVSS 3.1 <code class="vector" title="`+vec31UI+`">`)
	if hasSwitch(b) || e.meta(t) != file || e.commits(t) != before {
		t.Fatalf("after Cancel:\n%s", b)
	}
}

// Without a vector of the other version there is nothing to switch, and a
// request that asks for it is not followed.
func TestNoSwitch(t *testing.T) {
	e := setup(t)
	teamIn(e, "4.0")
	b := e.do(t, "alice", "GET", fshort+"/cvss/edit", nil, hxReq).Body.String()
	start := cvss.Carry(cvss.Vector{"AV": "N", "AC": "L", "PR": "N", "UI": "N"}, "4.0")
	start["AT"] = "N"
	wantVersion(t, "no vector", b, "4.0", start.String())
	b2 := e.calc(t, with(editorForm(b), "to", "3.1"))
	wantVersion(t, "no vector, 3.1 asked", b2, "4.0", start.String())
	if hasSwitch(b) || hasSwitch(b2) || strings.Contains(b2, "data-pstate title=") {
		t.Fatalf("a switch without a vector:\n%s", b2)
	}

	if err := e.srv.Store.UpdateCVSS("acme", fdir, vec40a, nil, "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	b = e.do(t, "alice", "GET", fshort+"/cvss/edit", nil, hxReq).Body.String()
	b2 = e.calc(t, with(editorForm(b), "to", "3.1"))
	wantVersion(t, "the team's version", b2, "4.0", vec40a)
	if hasSwitch(b) || hasSwitch(b2) {
		t.Fatal("a switch on a vector of the team's version")
	}
	e.refused(t, "a 3.1 form", with(vecForm(nil), "version", "3.1"), http.StatusConflict, versionNow4)
	e.refused(t, "a 3.1 form that asks for it", with(vecForm(nil), "version", "3.1", "to", "3.1"), http.StatusConflict, versionNow4)

	// back in 3.1 the switch is there for the 4.0 vector
	teamIn(e, "3.1")
	b = e.do(t, "alice", "GET", fshort+"/cvss/edit", nil, hxReq).Body.String()
	if !hasSwitch(b) {
		t.Fatalf("a 4.0 vector on a server in 3.1:\n%s", b)
	}
	wantVersion(t, "to 3.1", e.calc(t, with(editorForm(b), "to", "3.1")), "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/C:H/I:H/A:H")
}

// A switched calculator is a change: Save all does not close it.
func TestSwitchedIsNotUntouched(t *testing.T) {
	e := on40(t)
	before := e.commits(t)
	form := editorForm(e.calc(t, with(e.opened(t, "alice", "/cvss/edit"), "to", "4.0")))
	rec := e.do(t, "alice", "POST", saveAll, allForm(sent{"cvss", form}), hxReq)
	if b := rec.Body.String(); rec.Code != http.StatusBadRequest || !strings.Contains(b, "All 11 base metrics required") || !hasSwitch(b) || e.commits(t) != before {
		t.Fatalf("Save all: %d, %d commits\n%s", rec.Code, e.commits(t)-before, b)
	}
}

// A calculator open while an admin changes the version comes back in the new
// one with the picks and words that mean the same, and saves then. One of a
// finding that has a vector stays with it.
func TestAdminChangesVersionMeanwhile(t *testing.T) {
	picked := func(t *testing.T, e *env) (untouched, form url.Values) {
		t.Helper()
		untouched = e.opened(t, "alice", "/cvss/edit")
		return untouched, with(editorForm(e.calc(t, with(untouched, "AC", "H", "C", "H", "I", "L", "A", "N", "allreasons", "1"))), "reason_C", "reads every table", "reason_AC", "needs a race")
	}
	const carried = "CVSS:4.0/AV:N/AC:H/PR:N/UI:N/VC:H/VI:L/VA:N"

	e := setup(t)
	untouched, form := picked(t, e)
	e.scoreIn(t, "4.0")
	b := e.refused(t, "Save", form, http.StatusConflict, versionNow4)
	wantVersion(t, "drawn again", b, "4.0", carried)
	now := editorForm(b)
	if now.Get("reason_VC") != "reads every table" || now.Get("reason_AC") != "needs a race" {
		t.Fatalf("her words: %v", now)
	}
	before := e.commits(t)
	for _, c := range []struct {
		what   string
		form   url.Values
		status int
	}{{"untouched", untouched, 200}, {"changed", form, http.StatusConflict}} {
		rec := e.do(t, "alice", "POST", saveAll, allForm(sent{"cvss", c.form}), hxReq)
		if editor := strings.Contains(rec.Body.String(), versionNow4); rec.Code != c.status || editor != (c.status != 200) || e.commits(t) != before {
			t.Errorf("Save all, %s: %d, %d commits\n%s", c.what, rec.Code, e.commits(t)-before, rec.Body.String())
		}
	}
	want := "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N"
	e.saved(t, "the rest picked", with(now, "AT", "N", "SC", "N", "SI", "N", "SA", "N"), "set CVSS "+scoreOf(t, want))
	if m := e.meta(t); !strings.Contains(m, "\ncvss: "+want+"\n") || !strings.Contains(m, "VC: reads every table") {
		t.Fatalf("saved:\n%s", m)
	}

	e = setup(t)
	e.rated(t)
	_, form = picked(t, e)
	e.scoreIn(t, "4.0")
	want = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N"
	e.saved(t, "a finding with a 3.1 vector", form, "set CVSS "+scoreOf(t, want))
	if m := e.meta(t); !strings.Contains(m, "\ncvss: "+want+"\n") {
		t.Fatalf("saved:\n%s", m)
	}
}

// A draft of before the field version is a 3.1 one: restored on a server in
// 4.0 it stays so only beside a 3.1 vector.
func TestOldDraftOnNewVersion(t *testing.T) {
	draft := func(e *env) url.Values {
		d := draftOf(t, e.do(t, "alice", "GET", fshort+"/cvss/edit", nil, hxReq).Body.String(), fshort+"/cvss")
		d.Del("version")
		for k, v := range vecForm(nil) {
			d[k] = v
		}
		return d
	}
	e := setup(t)
	old := draft(e)
	teamIn(e, "4.0")
	b := e.calc(t, old)
	wantVersion(t, "no vector", b, "4.0", "CVSS:4.0/AV:N/AC:H/PR:N/UI:N/VC:H/VI:H/VA:N")
	if !strings.Contains(b, footSays(versionNow4)) {
		t.Fatalf("no message:\n%s", b)
	}

	e = on40(t)
	b = e.calc(t, draft(e))
	wantVersion(t, "a 3.1 vector", b, "3.1", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N")
	if strings.Contains(b, versionNow4) {
		t.Fatalf("a message beside a 3.1 vector:\n%s", b)
	}
}

// The switch asks for the calculator in the other version, as All reasons
// does with its state; Esc still presses Cancel.
func TestSwitchButtons(t *testing.T) {
	e := on40(t)
	b := e.do(t, "alice", "GET", fshort+"/cvss/edit", nil, hxReq).Body.String()
	button := func(id, version, pressed string) string {
		return `<button type="button" id="` + id + `" aria-pressed="` + pressed + `" hx-post="` + fshort + `/cvss/calc" hx-include="closest form" hx-vals='{"to": "` + version +
			`"}' hx-target="#cvss" hx-swap="outerHTML" hx-sync="closest form:replace">` + version + `</button>`
	}
	wantAll(t, "the head", b, `<div class="verhead"><h2>CVSS</h2><div class="seg verseg" role="group" aria-label="CVSS version">`+button("cvss-v3", "3.1", "true")+button("cvss-v4", "4.0", "false")+`</div></div>`)
	b = e.calc(t, with(editorForm(b), "to", "4.0"))
	wantAll(t, "switched", b, button("cvss-v3", "3.1", "false")+button("cvss-v4", "4.0", "true"))
	i := strings.Index(b, " data-guard-cancel")
	if i < 0 || !strings.HasPrefix(b[i:], " data-guard-cancel>Cancel</button>") {
		t.Errorf("the first button of Esc: %s", b[i:min(len(b), i+60)])
	}
	noInline(t, "the calculator", b)
}

// A template's calculator has the same switch.
func TestTemplateSwitch(t *testing.T) {
	e := setup(t)
	e.addTemplate(t, "hsts", "Missing HSTS header")
	teamIn(e, "4.0")
	b := e.do(t, "alice", "GET", "/templates/hsts/cvss/edit", nil, hxReq).Body.String()
	if !hasSwitch(b) || editorForm(b).Get("version") != "3.1" {
		t.Fatalf("the calculator:\n%s", b)
	}
	form := editorForm(e.do(t, "alice", "POST", "/templates/hsts/cvss/calc", with(editorForm(b), "to", "4.0"), hxReq).Body.String())
	if form.Get("version") != "4.0" || form.Get("VC") != "L" || form.Has("UI") {
		t.Fatalf("switched: %v", form)
	}
	if rec := e.do(t, "alice", "POST", "/templates/hsts/cvss", with(form, "AT", "N", "UI", "P", "SC", "N", "SI", "N", "SA", "N"), hxReq); rec.Code != 200 {
		t.Fatalf("Save: %d\n%s", rec.Code, rec.Body.String())
	}
	tp, err := e.srv.Store.Template("hsts")
	if err != nil {
		t.Fatal(err)
	}
	if got := tp.F.Meta.CVSS; got != "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N" {
		t.Fatalf("saved %s", got)
	}
}

// The lists of templates name the version of a vector that is not of the
// team's: a finding made from one gets it.
func TestTemplateVersionShown(t *testing.T) {
	e := setup(t)
	e.addTemplate(t, "hsts", "Missing HSTS header")
	e.addTemplate(t, "blank", "No vector")
	empty := ""
	if _, err := e.srv.Store.UpdateTemplateCVSS("blank", store.CVSSChange{Vector: &empty}, e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	cell := func(page, title string) string {
		t.Helper()
		b := e.do(t, "alice", "GET", page, nil, hxReq).Body.String()
		row := between(b, `title="`+title+`"`, "</tr>")
		return between(row, `<td class="num">`, "</td>")
	}
	tp, err := e.srv.Store.Template("hsts")
	if err != nil {
		t.Fatal(err)
	}
	score := scoreOf(t, tp.F.Meta.CVSS)
	for _, page := range []string{"/templates", "/e/acme/findings/new"} {
		for _, c := range []struct{ version, want string }{
			{"3.1", `<td class="num">` + score},
			{"4.0", `<td class="num"><span class="tplver mono">3.1</span> ` + score},
		} {
			teamIn(e, c.version)
			if got := cell(page, "Missing HSTS header"); got != c.want {
				t.Errorf("%s in %s: %q, want %q", page, c.version, got, c.want)
			}
			if got := cell(page, "No vector"); strings.Contains(got, "tplver") {
				t.Errorf("%s in %s, no vector: %q", page, c.version, got)
			}
		}
	}
	// "3.1 10.0": three characters of 13px, five of 14px, and the paddings
	styleSheet(t).want(t, ".tpltable th.c-num", "width: 104px")
}

// Save as template takes the vector as the finding has it, and the template
// is edited in that version.
func TestSavedTemplateKeepsVersion(t *testing.T) {
	e := on40(t)
	if rec := e.do(t, "alice", "POST", fshort+"/template", url.Values{"title": {"From the finding"}, "strip": {"details"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("Save as template: %d\n%s", rec.Code, rec.Body.String())
	}
	tp, err := e.srv.Store.Template("from-the-finding")
	if err != nil {
		t.Fatal(err)
	}
	if tp.F.Meta.CVSS != vec31UI {
		t.Fatalf("the template has %s", tp.F.Meta.CVSS)
	}
	form := editorForm(e.do(t, "alice", "GET", "/templates/from-the-finding/cvss/edit", nil, hxReq).Body.String())
	if rec := e.do(t, "alice", "POST", "/templates/from-the-finding/cvss", with(form, "AV", "A"), hxReq); form.Get("version") != "3.1" || rec.Code != 200 {
		t.Fatalf("edited in %s: %d\n%s", form.Get("version"), rec.Code, rec.Body.String())
	}
}

// The calculator's head shows the vector whole. Beside the chat it had 90 px of
// the 369 a vector of 3.1 needs: where the switch, the longest vector and the
// three boxes do not fit on one line, the vector goes under them. In the
// narrowest window it stands beside the title, over the boxes, and is cut. The
// widths on the screen are checked in a browser.
func TestCVSSEditorHeadShowsTheVector(t *testing.T) {
	css := styleSheet(t)
	css.want(t, ".verhead", "flex: none", "display: flex", "align-items: center", "gap: 12px")
	css.want(t, ".verseg > button", "height: 32px")
	// CVSS (about 50), the two buttons with their border
	title := 50 + 12 + 2*css.px(t, ".verseg > button", "--seg-w") + 2
	const char, box, gap = 8.4, 128, 12 // the vector's font is 14 px
	longest := char * float64(len("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"))
	two, at := css.under(t, ".scorehead", "@container")
	if line := 2*24 + title + gap + longest + 3*(gap+box); at < line {
		t.Errorf("one line down to %gpx, it needs %gpx", at, line)
	}
	css.wantIn(t, two, ".panel.cvss.editing .panelhead", "height: 104px", "flex-wrap: wrap", "align-content: center")
	css.wantIn(t, two, ".scorehead", "display: contents")
	least := 96.0
	for _, sel := range []string{".scorehead .scorebox", ".scorehead .tag", ".scorehead .btn"} {
		css.wantIn(t, two, sel, fmt.Sprintf("flex: 1 1 %gpx", least), "width: auto", fmt.Sprintf("max-width: %dpx", box), "padding: 0 4px")
	}

	// the vector has the second line, the boxes end the first
	narrow, last := css.under(t, ".panel.cvss.editing .pfoot", "@container")
	beside := fmt.Sprintf("@container (%gpx <= width < %gpx)", last, at)
	css.wantIn(t, beside, ".scorehead .vector", "order: 1", "flex: 1 0 100%")
	css.wantIn(t, beside, ".scorehead .scorebox", "margin-left: auto")
	if line := 2*24 + title + 3*(gap+least); last < line {
		t.Errorf("the boxes stand beside the title down to %gpx, they need %gpx", last, line)
	}
	if inside := 629 - 2*24.0; longest > inside {
		t.Errorf("the vector needs %gpx of %gpx in a window of 1296", longest, inside)
	}

	// under that the title and the vector fill the first line: no box fits beside
	// them, also where the title is the version alone (about 75)
	const kept = 180
	css.wantIn(t, narrow, ".scorehead .vector", fmt.Sprintf("flex: 1 1 calc(100%% - %dpx)", kept))
	if title+gap > kept {
		t.Errorf("the switch needs %gpx beside the vector, it has %d", title+gap, kept)
	}
	if left := kept - 75 - gap; float64(left) >= gap+least {
		t.Errorf("a box fits in the %dpx beside the vector", left)
	}
	if line, inside := 3*least+2*gap, 326.0; line > inside {
		t.Errorf("the boxes need %gpx of %gpx in the narrowest window", line, inside)
	}
	afterWide(t, css, two, ".panel.cvss.editing .panelhead", ".scorehead", ".scorehead .scorebox", ".scorehead .tag")
}
