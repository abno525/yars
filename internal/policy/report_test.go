package policy

import (
	"image/color"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// The pictures of the report sections (report/attachments/) can be pushed by
// the team. History keeps every one, so a bad one counts in each commit.
func TestPolicyReportAttachments(t *testing.T) {
	f := newFx(t)
	const dir = "report/attachments/"
	white := string(pngOf(t, color.White))
	for _, u := range []string{"alice", "bob", "dora"} {
		if ps := f.push(u, put(dir+"shot.png", white)); len(ps) != 0 {
			t.Errorf("%s: a picture refused: %v", u, ps)
		}
		f.reclone()
	}
	pointer := string(store.Pointer{SHA256: strings.Repeat("a", 64), Size: 5}.Bytes())
	for what, tc := range map[string]struct{ path, body, says string }{
		"bad name":  {dir + "my shot.png", white, "picture names are letters, digits"},
		"ending":    {dir + "shot.txt", white, "a report picture's name ends in .png"},
		"folder":    {dir + "a/shot.png", white, "(no folders)"},
		"text":      {dir + "notes.png", "notes", "report pictures are PNG"},
		"pointer":   {dir + "dump.png", pointer, "report pictures are PNG"},
		"program":   {dir + "x.png", program, "report pictures are PNG"},
		"too large": {dir + "big.png", white + strings.Repeat("\x00", store.MaxAttachment), "files over 10 MB are not accepted"},
		"a file":    {"report/attachments", white, "not allowed here"},
		"case":      {"report/Attachments/shot.png", white, "report/attachments/"},
	} {
		t.Run(what, func(t *testing.T) {
			f.reclone()
			if ps := f.push("alice", put(tc.path, tc.body)); !hasLine(ps, "commit ", tc.path) || !has(ps, tc.says) {
				t.Fatalf("got %v, want %q", ps, tc.says)
			}
			// a commit on top that takes it away leaves it in the history
			if ps := f.push("alice", func(d string) { os.RemoveAll(filepath.Join(d, tc.path)) }); !has(ps, tc.says) {
				t.Fatalf("removed again: %v", ps)
			}
		})
	}
	t.Run("executable", func(t *testing.T) {
		f.reclone()
		ps := f.push("alice", func(d string) {
			write(d, dir+"shot.png", white)
			os.Chmod(filepath.Join(d, dir+"shot.png"), 0o755)
		})
		if !has(ps, "report pictures cannot be executable") {
			t.Fatalf("got %v", ps)
		}
	})
	t.Run("deleted", func(t *testing.T) {
		if _, err := f.st.AddReportAttachment("acme", "old.png", pngOf(t, color.White), user("alice")); err != nil {
			t.Fatal(err)
		}
		f.reclone()
		if ps := f.push("pen2", func(d string) { os.Remove(filepath.Join(d, dir+"old.png")) }); len(ps) != 0 {
			t.Fatalf("a deletion refused: %v", ps)
		}
	})
	t.Run("token", func(t *testing.T) {
		f.reclone()
		f.c.Token = &db.TokenInfo{Scopes: []string{db.ScopeRead}}
		ps := f.push("alice", put(dir+"shot.png", white))
		f.c.Token = nil
		if !has(ps, "this token cannot edit") {
			t.Fatalf("got %v", ps)
		}
	})
	t.Run("off the team", func(t *testing.T) {
		f.reclone()
		if err := f.st.RemoveMember("acme", "pen2", user("dora")); err != nil {
			t.Fatal(err)
		}
		if ps := f.push("pen2", put(dir+"shot.png", white)); !has(ps, "you are not on the team") {
			t.Fatalf("got %v", ps)
		}
	})
	t.Run("purged", func(t *testing.T) {
		a := user("alice")
		grey := pngOf(t, color.Gray{Y: 99})
		if _, err := f.st.AddReportAttachment("acme", "login.png", grey, a); err != nil {
			t.Fatal(err)
		}
		if err := f.st.RedactReportAttachment("acme", "login.png", "", pngOf(t, color.Black), a); err != nil {
			t.Fatal(err)
		}
		f.reclone() // the clone from before the purge
		if err := f.st.PurgeReportAttachment("acme", "login.png", user("dora")); err != nil {
			t.Fatal(err)
		}
		if ps := f.push("alice", put(dir+"login.png", string(grey))); !has(ps, "brings back login.png, which was purged") {
			t.Fatalf("got %v", ps)
		}
	})
	t.Run("archived", func(t *testing.T) {
		f.reclone()
		if err := f.st.Archive("acme", user("dora")); err != nil {
			t.Fatal(err)
		}
		if ps := f.push("dora", put(dir+"shot.png", white)); !has(ps, "archived") {
			t.Fatalf("got %v", ps)
		}
	})
}

// Report-level sections (report/<slug>.md) can be pushed by the team; they
// must be Markdown bodies that keep the file's structure.
func TestPolicyReportSections(t *testing.T) {
	f := newFx(t)
	if ps := f.push("alice", func(d string) { write(d, "report/scope.md", "Only app.acme.\n") }); len(ps) != 0 {
		t.Fatalf("report section rejected: %v", ps)
	}
	f.reclone()
	if ps := f.push("alice", func(d string) { write(d, "report/scope.md", "x\n```\nunclosed\n") }); !has(ps, "report/scope.md") {
		t.Fatalf("broken body accepted: %v", ps)
	}
	f.reclone()
	for _, bad := range []string{"report/notes.txt", "report/a/b.md", "report/.hidden.md"} {
		if ps := f.push("alice", func(d string) { write(d, bad, "x\n") }); !has(ps, bad) {
			t.Fatalf("%s accepted: %v", bad, ps)
		}
		f.reclone()
	}
}
