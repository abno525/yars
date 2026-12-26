package web

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/abno525/yars/docs"
)

var (
	hrefRx = regexp.MustCompile(`href="([^"]*)"`)
	idRx   = regexp.MustCompile(` id="([^"]*)"`)
)

// Every link in a guide leads somewhere: to a heading of its page, to
// another guide of the app and a heading there, or, for a file the app does
// not show, to that file on GitHub. The heading's address on GitHub is the
// one the app gives it.
func TestGuideLinks(t *testing.T) {
	e := setup(t)
	bodies, ids := map[string]string{}, map[string]map[string]bool{}
	for _, name := range docs.Pages {
		b := e.do(t, "alice", "GET", "/docs/"+name, nil, nil).Body.String()
		ids[name] = map[string]bool{}
		for _, m := range idRx.FindAllStringSubmatch(b, -1) {
			if ids[name][m[1]] {
				t.Errorf("%s: two elements have the id %q", name, m[1])
			}
			ids[name][m[1]] = true
		}
		_, bodies[name], _ = strings.Cut(b, `<div class="md doc">`)
		bodies[name], _, _ = strings.Cut(bodies[name], "</section>")
	}
	outside := map[string]map[string]bool{} // a file's headings, as the app would name them
	for name, body := range bodies {
		for _, m := range hrefRx.FindAllStringSubmatch(body, -1) {
			to, frag, hasFrag := strings.Cut(m[1], "#")
			have := ids[name]
			switch {
			case strings.HasPrefix(to, guideRepo):
				file := strings.TrimPrefix(to, guideRepo)
				if outside[file] == nil {
					src, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(file)))
					if err != nil {
						t.Errorf("%s: %s: no such file", name, m[1])
						continue
					}
					outside[file] = map[string]bool{}
					for _, id := range idRx.FindAllStringSubmatch(string(e.srv.guides.HTML(string(src))), -1) {
						outside[file][id[1]] = true
					}
				}
				have = outside[file]
			case strings.HasPrefix(to, "/docs/"):
				if have = ids[strings.TrimPrefix(to, "/docs/")]; have == nil {
					t.Errorf("%s: %s: no such guide", name, m[1])
					continue
				}
			case strings.HasPrefix(to, "https://"), strings.HasPrefix(to, "http://"):
				continue
			case to != "":
				t.Errorf("%s: %s leads nowhere in the app", name, m[1])
				continue
			}
			if hasFrag && !have[frag] {
				t.Errorf("%s: %s: no such heading", name, m[1])
			}
		}
	}
	for page, want := range map[string]string{
		"git":       `href="#cloning-and-pulling"`,
		"exporters": `href="/docs/git#evidence"`,
		"config":    `href="` + guideRepo + `docs/deploy.md#logs"`,
	} {
		if !strings.Contains(bodies[page], want) {
			t.Errorf("%s lacks %s", page, want)
		}
	}
}

// Only the guides' headings have an address: one made of a finding's text
// could be that of a part of the page.
func TestFindingHeadingsHaveNoID(t *testing.T) {
	e := setup(t)
	rec := e.do(t, "alice", "GET", "/docs/git", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `<h2 id="cloning-and-pulling">`) {
		t.Fatalf("the guide's headings have no id: %d", rec.Code)
	}
	if h := string(e.srv.renderMD("### Files\n\n[git](git.md)")); h != "<h3>Files</h3>\n<p><a href=\"git.md\">git</a></p>\n" {
		t.Errorf("a finding's text: %s", h)
	}
}
