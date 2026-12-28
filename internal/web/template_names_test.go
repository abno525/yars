package web

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

// Several people who make a template of one title at the same moment get one
// each: the name is taken under the lock.
func TestNewTemplatesOfOneTitle(t *testing.T) {
	e := setup(t)
	const n = 6
	at := make([]string, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			user := []string{"alice", "bob", "dora"}[i%3]
			at[i] = e.do(t, user, "POST", "/templates/new", url.Values{"title": {"Missing HSTS"}}, nil).Header().Get("Location")
		}()
	}
	wg.Wait()
	slices.Sort(at)
	want := []string{"/templates/missing-hsts", "/templates/missing-hsts-2", "/templates/missing-hsts-3", "/templates/missing-hsts-4", "/templates/missing-hsts-5", "/templates/missing-hsts-6"}
	if ts, err := e.srv.Store.Templates(); err != nil || len(ts) != n || !slices.Equal(at, want) {
		t.Fatalf("%d templates, %v, at %q", len(ts), err, at)
	}
}

// A template whose file does not read keeps its name, and the next one is
// free. The name "new" is the address of the button.
func TestNewTemplateNameTaken(t *testing.T) {
	e := setup(t)
	e.addTemplate(t, "hsts", "Missing HSTS")
	if err := os.WriteFile(filepath.Join(e.dir, ".yars", "templates", "odd.md"), []byte("---\ntitle: [\n---\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for title, want := range map[string]string{"Odd": "/templates/odd-2", "HSTS": "/templates/hsts-2", "New": "/templates/new-2"} {
		if rec := e.do(t, "alice", "POST", "/templates/new", url.Values{"title": {title}}, nil); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
			t.Errorf("%s: %d, at %q, want %s", title, rec.Code, rec.Header().Get("Location"), want)
		}
	}
}

// New template and Save as template answer when the templates cannot be read.
func TestNewTemplateWithoutTheFolder(t *testing.T) {
	e := setup(t)
	p := filepath.Join(e.dir, ".yars", "templates")
	if err := os.RemoveAll(p); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("no folder"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, at := range []string{"/templates/new", fshort + "/template"} {
		done := make(chan int, 1)
		go func() {
			done <- e.do(t, "alice", "POST", at, url.Values{"title": {"Missing HSTS"}}, nil).Code
		}()
		select {
		case code := <-done:
			if code != http.StatusInternalServerError {
				t.Errorf("%s: %d", at, code)
			}
		case <-time.After(5 * time.Second):
			os.Remove(p) // a search for a free name ends now
			<-done
			t.Fatalf("%s does not answer", at)
		}
	}
}
