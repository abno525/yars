package policy

import (
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
)

// Vectors beside crit: one more of 3.1, and two of 4.0.
const (
	high31 = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
	one40  = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	two40  = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
)

// scored gives a finding the vector and its rating.
func scored(vector string) func(*finding.Finding) {
	return func(fd *finding.Finding) {
		fd.SetMeta("cvss", vector)
		fd.SetMeta("severity", cvss.Derive(vector, ""))
	}
}

// A pushed vector is of the team's CVSS version, or of the one the server's
// copy has: a push from before the version changed is judged as the
// website judges an edit.
func TestPolicyCVSSVersion(t *testing.T) {
	const in31, in40 = "this server scores in CVSS 3.1", "this server scores in CVSS 4.0"
	noC := func(fd *finding.Finding) { fd.SetMeta("cvss_reasons", map[string]string{"AC": "no race"}) }
	both := func(fns ...func(*finding.Finding)) func(*finding.Finding) {
		return func(fd *finding.Finding) {
			for _, fn := range fns {
				fn(fd)
			}
		}
	}
	reasons := func(fd *finding.Finding) {
		fd.SetMeta("cvss_reasons", map[string]string{"AC": "no race", "C": "every table"})
	}
	for _, c := range []struct {
		name, team string
		have       func(*finding.Finding) // the server's copy
		edit       func(*finding.Finding)
		want       string
	}{
		{"an edit of Impact", "4.0", scored(crit), func(fd *finding.Finding) { fd.SetSection("Impact", "Full read.") }, ""},
		{"another 3.1 vector", "4.0", scored(crit), scored(high31), ""},
		{"moved to 4.0", "4.0", scored(crit), scored(one40), ""},
		{"moved back to 3.1", "4.0", scored(one40), scored(crit), "CVSS vector " + crit + ": " + in40},
		{"a first vector of 3.1", "4.0", func(*finding.Finding) {}, scored(crit), "CVSS vector " + crit + ": " + in40},
		{"moved, the reason of C left", "4.0", both(scored(crit), reasons), scored(one40), "cvss_reasons C: not a CVSS 4.0 metric; remove it"},
		{"moved, the reason of C removed", "4.0", both(scored(crit), reasons), both(scored(one40), noC), ""},
		{"a first vector of 4.0", "3.1", func(*finding.Finding) {}, scored(one40), "CVSS vector " + one40 + ": " + in31},
		{"a 4.0 vector over a 3.1 one", "3.1", scored(crit), scored(one40), "CVSS vector " + one40 + ": " + in31},
		{"another 4.0 vector", "3.1", scored(one40), scored(two40), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFx(t)
			f.c.Cfg.CVSS = config.CVSSConfig{Version: c.team}
			editMeta(f.repo().Dir, c.have)
			git(t, f.repo().Dir, "commit", "--allow-empty", "-qam", "as it was")
			f.reclone()
			wantOnly(t, f.push("alice", func(d string) { editMeta(d, c.edit) }), fdir+"/finding.md: "+c.want, c.want == "")

			// a template the same way
			f.on("")
			tpl := func(meta func(*finding.Finding), body string) func(string) {
				fd := finding.New("", "HSTS", "", []string{"Impact"})
				fd.Meta.Status = ""
				fd, err := finding.Parse(fd.Bytes())
				if err != nil {
					t.Fatal(err)
				}
				c.have(fd)
				meta(fd)
				fd.SetSection("Description", body)
				return put(".yars/templates/hsts.md", string(fd.Bytes()))
			}
			tpl(func(*finding.Finding) {}, "first")(f.srv.Dir)
			git(t, f.srv.Dir, "add", "-A")
			git(t, f.srv.Dir, "commit", "-qm", "template")
			f.reclone()
			wantOnly(t, f.push("dora", tpl(c.edit, "second")), ".yars/templates/hsts.md: "+c.want, c.want == "")
		})
	}

	// a new finding has no vector of its own yet
	f := newFx(t)
	f.c.Cfg.CVSS = config.CVSSConfig{Version: "4.0"}
	xss := func(vector string) func(string) {
		return newFinding("F-002-xss", "id: F-002\ntitle: XSS\nauthor: alice\nseverity: "+cvss.Derive(vector, "")+"\ncvss: "+vector+"\n")
	}
	wantOnly(t, f.push("alice", xss(crit)), "findings/F-002-xss/finding.md: CVSS vector "+crit+": "+in40, false)
	f.reclone()
	wantOnly(t, f.push("alice", xss(one40)), "", true)

	// cleared in one commit and written again in the next: the push counts
	editMeta(f.repo().Dir, scored(crit))
	git(t, f.repo().Dir, "commit", "-qam", "as it was")
	f.reclone()
	f.step("alice", func(d string) { editMeta(d, set("cvss", nil)) })
	wantOnly(t, f.push("alice", func(d string) { editMeta(d, scored(high31)) }), "", true)
}

// A pushed config.yaml moves the server to 4.0 with the usual values of 3.1
// taken out: the refusal names them all. After it a vector of 4.0 is taken.
func TestPolicyConfigTo40(t *testing.T) {
	f := newFx(t).on("")
	left := "cvss:\n  version: \"4.0\"\n  standard: {AV: N, AC: L, PR: N, UI: N, S: U, C: N, I: N, A: N}\n"
	wantOnly(t, f.push("dora", put(".yars/config.yaml", left)), ".yars/config.yaml: cannot load: config: cvss.standard A, C, I, S: not CVSS 4.0 metrics; remove them", false)
	const moved = "cvss:\n  version: \"4.0\"\n  standard: {AV: N, AC: L, PR: N, UI: N}\n"
	f.reclone()
	if ps := f.push("dan", put(".yars/config.yaml", moved)); len(ps) == 0 {
		t.Error("a director who is no admin moved the server to 4.0")
	}
	f.reclone()
	wantOnly(t, f.push("dora", put(".yars/config.yaml", moved)), "", true)
	cfg, err := config.Parse([]byte(moved))
	if err != nil {
		t.Fatal(err)
	}
	f.c.Cfg = cfg
	f.on("acme")
	wantOnly(t, f.push("alice", func(d string) { editMeta(d, scored(one40)) }), "", true)
}

// wantOnly checks that a push has the one problem that ends in want, or none.
func wantOnly(t *testing.T, ps []string, want string, none bool) {
	t.Helper()
	if none && len(ps) != 0 || !none && (len(ps) != 1 || !strings.HasSuffix(ps[0], want)) {
		t.Errorf("problems %q, want %q", ps, want)
	}
}
