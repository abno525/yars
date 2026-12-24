package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
)

// moving records a move of the test finding out of the engagement, done or
// not.
func (f *fx) moving(done bool) {
	f.t.Helper()
	if err := f.st.DB().Tx(func(tx *db.Tx) error {
		if err := tx.PutMove(db.Move{FromEng: "acme", FromFid: "F-001", FromDir: "F-001-sqli", ToEng: "zqbeta", ToFid: "F-007", ToDir: "F-007-sqli", By: "dora", At: "2026-12-01T10:00:00Z"}); err != nil || !done {
			return err
		}
		return tx.EndMove("acme", "F-001")
	}); err != nil {
		f.t.Fatal(err)
	}
}

// While a finding waits for the end of its move nobody pushes to it, a
// director neither: the end deletes this copy. The refusal does not name the
// other engagement.
func TestPolicyMoving(t *testing.T) {
	const why = "F-001 is being moved; it can no longer be changed here"
	edits := map[string]func(string){
		"text":              func(d string) { editMeta(d, func(fd *finding.Finding) { fd.SetSection("Impact", "new") }) },
		"another number":    func(d string) { editMeta(d, set("id", "F-005")) },
		"an attachment":     put(fdir+"/attachments/b.txt", "new"),
		"an attachment off": func(d string) { os.Remove(filepath.Join(d, fdir, "attachments/a.txt")) },
		"a deletion":        func(d string) { os.RemoveAll(filepath.Join(d, fdir)) },
		"a renamed folder": func(d string) {
			os.Rename(filepath.Join(d, fdir), filepath.Join(d, "findings/F-001-renamed"))
		},
	}
	for name, c := range map[string]struct {
		make  func(*testing.T) *fx
		users []string
	}{
		"standard": {newFx, []string{"alice", "bob", "dora"}},
		"simple":   {newSimpleFx, []string{"anna", "ben"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := c.make(t)
			if _, err := f.st.AddAttachment("acme", "F-001-sqli", "a.txt", []byte("x"), user("dora")); err != nil {
				t.Fatal(err)
			}
			other, err := f.st.CreateFinding("acme", "XSS", user("alice").GitAuthor())
			if err != nil {
				t.Fatal(err)
			}
			director := c.users[len(c.users)-1]
			for what, edit := range edits {
				f.reclone()
				if ps := f.push(director, edit); len(ps) != 0 && what != "another number" {
					t.Errorf("%s, no move: %q", what, ps)
				}
			}
			f.moving(false)
			for what, edit := range edits {
				for _, u := range c.users {
					f.reclone()
					ps := f.push(u, edit)
					if !has(ps, why) {
						t.Errorf("%s by %s: %q", what, u, ps)
					}
					if strings.Contains(strings.Join(ps, " "), "zqbeta") {
						t.Errorf("%s by %s names the engagement: %q", what, u, ps)
					}
				}
			}
			f.reclone()
			if ps := f.push(c.users[0], put("findings/"+other.Dir+"/attachments/b.txt", "new")); len(ps) != 0 {
				t.Errorf("another finding: %q", ps)
			}
		})
	}
}

// Taken away and put back in one push, the finding is as it was: a change of
// it in between is refused all the same.
func TestPolicyMovingPutBack(t *testing.T) {
	f := newFx(t)
	f.moving(false)
	c1 := f.step("dora", func(d string) { os.RemoveAll(filepath.Join(d, fdir)) })
	f.putBack("dora")
	if ps := f.check("dora", git(t, f.clone, "rev-parse", "HEAD")); !hasLine(ps, "commit "+c1+" "+fdir+"/finding.md: ", "F-001 is being moved") {
		t.Fatalf("%q", ps)
	}
}

// A database that does not answer is no permission.
func TestPolicyMovingInDoubt(t *testing.T) {
	f := newFx(t)
	if _, err := f.st.DB().Exec("DROP TABLE moves"); err != nil {
		t.Fatal(err)
	}
	if ps := f.push("dora", func(d string) { os.RemoveAll(filepath.Join(d, fdir)) }); !has(ps, "the workflow state of F-001 could not be read; push again in a moment") {
		t.Fatalf("%q", ps)
	}
}

// The number of a moved finding is used up however either is written.
func TestPolicyMovedShortNumber(t *testing.T) {
	f := newFx(t)
	if err := f.st.DB().Tx(func(tx *db.Tx) error {
		if err := tx.PutMove(db.Move{FromEng: "acme", FromFid: "F-5", FromDir: "F-5-short", ToEng: "zqbeta", ToFid: "F-007", ToDir: "F-007-short", By: "dora", At: "2026-12-01T10:00:00Z"}); err != nil {
			return err
		}
		return tx.EndMove("acme", "F-5")
	}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"F-5", "F-005", "F-0005"} {
		f.reclone()
		if ps := f.push("alice", put("findings/"+id+"-new/finding.md", "---\nid: "+id+"\ntitle: New\nauthor: alice\n---\n\n## Description\n\nx\n")); !has(ps, "id "+id+" belonged to a deleted finding") {
			t.Errorf("%s accepted: %q", id, ps)
		}
	}
}

// After the move an old clone cannot bring the finding back under its old
// number, whoever pushes.
func TestPolicyMovedBack(t *testing.T) {
	for name, c := range map[string]struct {
		user   string
		scopes []string
	}{
		"its author":           {"alice", nil},
		"a director":           {"dora", nil},
		"a token that creates": {"alice", []string{"create"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFx(t)
			old, err := os.ReadFile(filepath.Join(f.clone, fdir, "finding.md"))
			if err != nil {
				t.Fatal(err)
			}
			git(t, f.repo().Dir, "rm", "-rq", fdir)
			git(t, f.repo().Dir, "commit", "-qm", "F-001: moved to another engagement")
			f.moving(true)
			f.reclone()
			if c.scopes != nil {
				f.c.Token = &db.TokenInfo{Scopes: c.scopes}
			}
			if ps := f.push(c.user, put(fdir+"/finding.md", string(old))); !has(ps, "F-001 belonged to a deleted finding; use a new number") {
				t.Fatalf("%q", ps)
			}
		})
	}
}
