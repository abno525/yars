package index

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/seed"
	"github.com/abno525/yars/internal/store"
)

const bigEngs, bigFindings = 60, 40 // engagements, findings in each

// bigPara is a paragraph of about 400 bytes; six of them in each of the five
// sections make a finding of 12 KB.
const bigPara = "The service trusts the identifier of the tenant in the request and reads the record without asking whose it is. " +
	"Any account that is **signed in** can walk through the numbers and read what other customers stored: names, addresses, " +
	"invoices and the notes of the support team. The same holds for the export, which takes the identifier from the link, " +
	"and for the older interface, which the mobile application still uses.\n\n"

// Around the text of every finding's last section: zqonly is the language of
// a code fence and nothing else, zqfence is one first and stands in the last
// line too, zqlast stands there alone.
const (
	bigCode = "```zqonly\nid=7\n```\n\n```zqfence\nGET /export?id=7\n```\n\n"
	bigEnd  = "At the end stand zqlast and zqfence.\n"
)

// bigIndex is an index, not built yet, over 2,400 findings of 12 KB, and the
// size of their files. One finding in 120 holds zqneedle, at its end.
func bigIndex(tb testing.TB) (*Index, *store.Store, int) {
	tb.Helper()
	dir := filepath.Join(tb.TempDir(), "data")
	r, err := gitrepo.Init(dir)
	if err != nil {
		tb.Fatal(err)
	}
	if _, err := seed.Fill(dir, seed.Options{Engagements: bigEngs, Findings: bigFindings}); err != nil {
		tb.Fatal(err)
	}
	cfg, err := config.Load(dir)
	if err != nil {
		tb.Fatal(err)
	}
	d, err := db.Open(db.Path(dir))
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { d.Close() })
	s := store.New(r, cfg, d)
	size, n := 0, 0
	for i := range bigEngs {
		id := seed.EngID(i)
		refs, err := s.ListFindings(id)
		if err != nil || len(refs) != bigFindings {
			tb.Fatal(len(refs), err)
		}
		er, err := s.EngRepo(id)
		if err != nil {
			tb.Fatal(err)
		}
		for _, ref := range refs {
			for k, sec := range ref.F.Sections {
				body := strings.Repeat(bigPara, 6)
				if k == len(ref.F.Sections)-1 {
					body = bigCode + body + bigEnd
					if n%120 == 0 {
						body += "zqneedle\n"
					}
				}
				ref.F.SetSection(sec.Name, body)
			}
			raw := ref.F.Bytes()
			if err := os.WriteFile(filepath.Join(er.Dir, "findings", ref.Dir, "finding.md"), raw, 0o600); err != nil {
				tb.Fatal(err)
			}
			size += len(raw)
			n++
		}
		if err := er.Commit([]string{"findings"}, "longer texts", alice); err != nil {
			tb.Fatal(err)
		}
		s.Invalidate(id)
	}
	return New(s, r), s, size
}

// excerpts reads the text around the hits of rows, as a page shows them, and
// counts those with a marked word.
func excerpts(tb testing.TB, s *store.Store, rows []Row, words []string) int {
	marked := 0
	for _, r := range rows {
		secs, err := s.SectionsOf(r.EngID, r.Dir)
		if err != nil {
			tb.Fatal(err)
		}
		if slices.ContainsFunc(FindHit(r, secs, words).Parts, func(p Part) bool { return p.Hit }) {
			marked++
		}
	}
	return marked
}

func heap() int {
	runtime.GC()
	runtime.GC() // what the first one's finalizers let go
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int(m.HeapAlloc)
}

// The time and the memory of a search over 2,400 findings. It runs only with
// YARS_BENCH=1 (it needs a quiet machine).
func TestSearchBudget(t *testing.T) {
	if os.Getenv("YARS_BENCH") != "1" {
		t.Skip("run with YARS_BENCH=1")
	}
	ix, s, size := bigIndex(t)
	before := heap()
	if n := ix.Findings(); n != bigEngs*bigFindings {
		t.Fatalf("%d findings", n)
	}
	after := heap()
	const mb = 1 << 20
	t.Logf("files %d MB, heap of the index %d MB (built in %s)", size/mb, (after-before)/mb, ix.LastBuild().Round(time.Millisecond))
	body := 0
	for _, e := range ix.engs {
		for _, r := range e.rows {
			body += len(r.body)
		}
	}
	t.Logf("text kept for the search: %.3f of the files", float64(body)/float64(size))
	if body > size {
		t.Errorf("%d bytes of text for %d bytes of files", body, size)
	}

	p95 := func(name string, limit time.Duration, fn func()) {
		t.Helper()
		fn()
		var ds []time.Duration
		for range 50 {
			t0 := time.Now()
			fn()
			ds = append(ds, time.Since(t0))
		}
		slices.Sort(ds)
		got := ds[(len(ds)*95+99)/100-1] // nearest rank
		t.Logf("%-40s p95 %8s  (limit %s)", name, got.Round(10*time.Microsecond), limit)
		if got > limit {
			t.Errorf("%s: %s, limit %s", name, got, limit)
		}
	}
	search := func(words []string, want int) func() {
		return func() {
			if rows, err := ix.Search(words, "", everywhere); err != nil || len(rows) != want {
				t.Fatalf("%d hits, want %d (%v)", len(rows), want, err)
			}
		}
	}
	p95("a word of every finding", 30*time.Millisecond, search(Words("tenant"), bigEngs*bigFindings))
	p95("a word of 20 findings", 30*time.Millisecond, search(Words("zqneedle"), bigEngs*bigFindings/120))
	p95("a word of none", 30*time.Millisecond, search(Words("tenantless"), 0)) // every text to its end
	// the place of the word decides how much of a finding is read
	for _, c := range []struct {
		place, word string
		marked      int
	}{
		{"in the first line", "tenant", 200},
		{"in the last section", "zqlast", 200},
		{"first a code fence's language", "zqfence", 200},
		{"only a code fence's language", "zqonly", 0},
	} {
		words := Words(c.word)
		rows, err := ix.Search(words, "", everywhere)
		if err != nil || len(rows) < 200 {
			t.Fatalf("%s: %d hits (%v)", c.word, len(rows), err)
		}
		p95("200 excerpts, "+c.place, 60*time.Millisecond, func() {
			if n := excerpts(t, s, rows[:200], words); n != c.marked {
				t.Fatalf("%s: %d of 200 excerpts with a marked word, want %d", c.word, n, c.marked)
			}
		})
	}
}

func BenchmarkSearch(b *testing.B) {
	ix, _, _ := bigIndex(b)
	for _, c := range []struct{ name, word string }{{"every", "tenant"}, {"few", "zqneedle"}} {
		words := Words(c.word)
		if _, err := ix.Search(words, "", everywhere); err != nil {
			b.Fatal(err)
		}
		b.Run(c.name, func(b *testing.B) {
			for b.Loop() {
				ix.Search(words, "", everywhere)
			}
		})
	}
}

func BenchmarkExcerpts200(b *testing.B) {
	ix, s, _ := bigIndex(b)
	words := Words("tenant")
	rows, err := ix.Search(words, "", everywhere)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for b.Loop() {
		excerpts(b, s, rows[:200], words)
	}
}
