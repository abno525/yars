package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/secret"
	"github.com/abno525/yars/internal/store"
)

// lintData is a data folder (with its database) that has one engagement,
// acme, with the finding F-001 "Bad title.", and the rules in ruleYAML.
func lintData(t *testing.T, ruleYAML string) string {
	t.Helper()
	dir := t.TempDir()
	if err := cmdInit([]string{dir}); err != nil {
		t.Fatal(err)
	}
	rd := rules.DirFor(dir)
	os.MkdirAll(rd, 0o755)
	if err := os.WriteFile(filepath.Join(rd, "style.yaml"), []byte(ruleYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	r, _ := gitrepo.Open(dir)
	st := store.New(r, config.Default(), nil)
	a := gitrepo.Author{Name: "t", Email: "t@t"}
	if err := st.CreateEngagement(store.Engagement{ID: "acme", Name: "ACME"}, a); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateFinding("acme", "Bad title.", a); err != nil {
		t.Fatal(err)
	}
	return dir
}

// yars lint on the data folder leaves out what was dismissed on the finding
// page: a dismissed error is not printed and does not make the exit code 1.
func TestLintHonoursDismissals(t *testing.T) {
	dir := lintData(t, "- id: no-dot\n  target: title\n  regex_forbid: '\\.$'\n  message: No dot\n- id: no-bad\n  level: warning\n  target: title\n  regex_forbid: 'Bad'\n")
	var out bytes.Buffer
	if code, err := cmdLint([]string{"--data", dir}, &out); code != 1 || err != nil || !strings.Contains(out.String(), "acme/F-001 error no-dot: No dot") {
		t.Fatalf("before: code %d err %v:\n%s", code, err, out.String())
	}
	d := openDB(t, dir)
	err := d.TxFor("acme", func(tx *db.Tx) error {
		return tx.Dismiss(db.Dismissal{Eng: "acme", Fid: "F-001", Rule: "no-dot", QuoteHash: db.ViolationHash("title", "."), Level: "error", By: "bob", Reason: "the client's name ends so"})
	})
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	code, err := cmdLint([]string{"--data", dir}, &out)
	if code != 0 || err != nil || strings.Contains(out.String(), "no-dot") || !strings.Contains(out.String(), "acme/F-001 warning no-bad") || !strings.Contains(out.String(), "1 finding(s) checked") {
		t.Fatalf("after the dismissal: code %d err %v:\n%s", code, err, out.String())
	}
}

// A dismissal covers the matches its row had: yars lint on the data folder
// prints a row that has more matches now, as the website shows it open.
func TestLintDismissalCoversItsCount(t *testing.T) {
	// "Bad title." holds the letter t twice: one row that stands for two
	dir := lintData(t, "- id: no-t\n  target: title\n  regex_forbid: 't'\n  message: No t\n")
	d := openDB(t, dir)
	dismiss := func(covers int) {
		t.Helper()
		err := d.TxFor("acme", func(tx *db.Tx) error {
			return tx.Dismiss(db.Dismissal{Eng: "acme", Fid: "F-001", Rule: "no-t", QuoteHash: db.ViolationHash("title", "t"), Level: "error", By: "bob", Reason: "fine", Covers: covers})
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	dismiss(1)
	if code, err := cmdLint([]string{"--data", dir}, &out); code != 1 || err != nil || !strings.Contains(out.String(), "acme/F-001 error no-t: No t") {
		t.Fatalf("a dismissal of one match, two now: code %d err %v:\n%s", code, err, out.String())
	}
	out.Reset()
	dismiss(2)
	if code, err := cmdLint([]string{"--data", dir}, &out); code != 0 || err != nil || strings.Contains(out.String(), "no-t") {
		t.Fatalf("a dismissal of both matches: code %d err %v:\n%s", code, err, out.String())
	}
}

// yars lint on the data folder prints an error that was dismissed as a warning,
// before its rule's level went up, as the website shows it open.
func TestLintDismissalHoldsForItsLevel(t *testing.T) {
	dir := lintData(t, "- id: no-dot\n  target: title\n  regex_forbid: '\\.$'\n  message: No dot\n")
	d := openDB(t, dir)
	err := d.TxFor("acme", func(tx *db.Tx) error {
		return tx.Dismiss(db.Dismissal{Eng: "acme", Fid: "F-001", Rule: "no-dot", QuoteHash: db.ViolationHash("title", "."), Level: "warning", By: "alice", Reason: "fine", Covers: 1})
	})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code, err := cmdLint([]string{"--data", dir}, &out); code != 1 || err != nil || !strings.Contains(out.String(), "acme/F-001 error no-dot: No dot") {
		t.Fatalf("code %d err %v:\n%s", code, err, out.String())
	}
}

// aiCounter is a fake OpenAI-compatible provider: it counts its requests,
// keeps the last key it was sent and answers with no violations.
type aiCounter struct {
	*httptest.Server
	hits atomic.Int32
	auth atomic.Value
}

func newAICounter(t *testing.T) *aiCounter {
	c := &aiCounter{}
	c.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.hits.Add(1)
		c.auth.Store(r.Header.Get("Authorization"))
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, `{"choices":[{"message":{"content":"{\"violations\":[]}"}}]}`)
	}))
	t.Cleanup(c.Close)
	return c
}

// yars lint --all honours the engagement's AI switch, on the data folder and
// in a folder without a database (a clone): with ai: off in engagement.yaml
// the provider is not asked, for the whole folder and for one finding, and
// no notice is printed. On again, it is asked.
func TestLintAllHonoursTheEngagementAISwitch(t *testing.T) {
	ai := newAICounter(t)
	dir := lintData(t, "- id: acr\n  level: warning\n  target: title\n  ai: Expand acronyms.\n")
	t.Setenv("YARS_TEST_LINT_KEY", "env-key")
	if err := os.WriteFile(config.ConfigPath(dir), []byte("ai:\n  provider: openai\n  base_url: "+ai.URL+"\n  model: m1\n  api_key_env: YARS_TEST_LINT_KEY\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	engFile := filepath.Join(dir, "engagements", "acme", "engagement.yaml")
	on, err := os.ReadFile(engFile)
	if err != nil {
		t.Fatal(err)
	}
	set := func(body string) {
		t.Helper()
		if err := os.WriteFile(engFile, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	lint := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if code, err := cmdLint(append([]string{"--data", dir, "--all"}, args...), &out); code != 0 || err != nil {
			t.Fatalf("code %d err %v:\n%s", code, err, out.String())
		}
		return out.String()
	}
	for _, where := range []string{"the data folder", "a clone"} {
		if where == "a clone" { // no database: config.yaml and the files alone
			if err := os.Remove(db.Path(dir)); err != nil {
				t.Fatal(err)
			}
			if d, err := existingDB(dir); err != nil || d != nil {
				t.Fatalf("the folder still has a database (%v)", err)
			}
		}
		base := ai.hits.Load()
		lint()
		if ai.hits.Load() != base+1 {
			t.Fatalf("%s, AI on: %d requests", where, ai.hits.Load()-base)
		}
		set(strings.TrimRight(string(on), "\n") + "\nai: off\n")
		for _, args := range [][]string{nil, {"acme"}, {"acme/F-001"}} {
			out := lint(args...)
			if ai.hits.Load() != base+1 || strings.Contains(out, "acr") || strings.Contains(out, "AI rules skipped") || !strings.Contains(out, "1 finding(s) checked") {
				t.Fatalf("%s, AI off, lint %v: %d requests:\n%s", where, args, ai.hits.Load()-base, out)
			}
		}
		set(string(on))
		lint("acme/F-001")
		if ai.hits.Load() != base+2 {
			t.Fatalf("%s, AI on again: %d requests", where, ai.hits.Load()-base)
		}
	}
}

// yars lint --all on the data folder uses the AI settings saved on Admin ›
// AI, as the server does: Off there sends nothing, and an address and a key
// saved there are the ones asked. A folder without a key file gets none.
func TestLintAllUsesStoredAISettings(t *testing.T) {
	conf, saved := newAICounter(t), newAICounter(t)
	dir := lintData(t, "- id: acr\n  level: warning\n  target: title\n  ai: Expand acronyms.\n")
	t.Setenv("YARS_TEST_LINT_KEY", "env-key")
	if err := os.WriteFile(config.ConfigPath(dir), []byte("ai:\n  provider: openai\n  base_url: "+conf.URL+"\n  model: m1\n  api_key_env: YARS_TEST_LINT_KEY\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lint := func() string {
		t.Helper()
		var out bytes.Buffer
		if code, err := cmdLint([]string{"--data", dir, "--all"}, &out); code != 0 || err != nil {
			t.Fatalf("code %d err %v:\n%s", code, err, out.String())
		}
		return out.String()
	}
	// nothing saved: config.yaml's provider with the environment's key
	lint()
	if conf.hits.Load() != 1 || conf.auth.Load() != "Bearer env-key" {
		t.Fatalf("config.yaml alone: %d requests, key %v", conf.hits.Load(), conf.auth.Load())
	}
	d := openDB(t, dir)
	// Off on the admin page: no request, and the rule says it did not run
	if err := d.SetSetting(db.AIProviderKey, rules.ProviderOff); err != nil {
		t.Fatal(err)
	}
	if out := lint(); conf.hits.Load() != 1 || !strings.Contains(out, "AI rules skipped: no AI provider configured") {
		t.Fatalf("Off: %d requests:\n%s", conf.hits.Load(), out)
	}
	// an address and a key saved there: that address is asked, with that key
	box, err := secret.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := box.Encrypt("saved-key")
	for k, v := range map[string]string{db.AIProviderKey: "openai", db.AIBaseKey: saved.URL, db.AIModelKey: "m2", db.AIKeyKey: enc} {
		if err := d.SetSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
	lint()
	if conf.hits.Load() != 1 || saved.hits.Load() != 1 || saved.auth.Load() != "Bearer saved-key" {
		t.Fatalf("saved settings: %d and %d requests, key %v", conf.hits.Load(), saved.hits.Load(), saved.auth.Load())
	}
	// without the folder's key file the saved key is not read, and the
	// command makes no key file
	if err := os.Remove(secret.KeyPath(dir)); err != nil {
		t.Fatal(err)
	}
	if out := lint(); saved.hits.Load() != 1 || !strings.Contains(out, "AI rules skipped") {
		t.Fatalf("no key file: %d requests:\n%s", saved.hits.Load(), out)
	}
	if _, err := os.Stat(secret.KeyPath(dir)); err == nil {
		t.Fatal("yars lint made a key file")
	}
}
