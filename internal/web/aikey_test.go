package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
)

// The key saved on Admin › AI is for the provider and the address it was
// entered for. Another model, or Off and on again, keeps it; another address or
// provider needs its own, and the page then says No key.
func TestAIKeyIsForItsAddress(t *testing.T) {
	e := setupSerial(t)
	e.rules(t, "- id: ai\n  level: warning\n  ai: Be short.\n", nil)
	e.srv.wireAI()
	serve := func() (string, *[]string) {
		got := &[]string{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			*got = append(*got, r.Header.Get("Authorization")+r.Header.Get("x-api-key"))
			io.WriteString(w, `{"choices":[{"message":{"content":"{\"violations\":[]}"}}]}`)
		}))
		t.Cleanup(srv.Close)
		return srv.URL, got
	}
	first, gotFirst := serve()
	second, gotSecond := serve()
	const key = "sk-test-0123456789"
	for _, c := range []struct {
		name, provider, base, model, key string
		tag                              string // the state on the page
		kept                             bool   // the page shows the key's ending
		first, second                    int    // the calls so far, after Test
	}{
		{"entered", "openai", first, "m1", key, "Not tested", true, 1, 0},
		{"another model", "openai", first, "m2", "", "Not tested", true, 2, 0},
		{"a slash at the end", "openai", first + "/", "m2", "", "Not tested", true, 3, 0},
		{"off", "off", first, "m2", "", "Off", true, 3, 0},
		{"on again", "openai", first, "m2", "", "Not tested", true, 4, 0},
		{"another address", "openai", second, "m2", "", "No key", false, 4, 0},
		{"the first address again", "openai", first, "m2", "", "No key", false, 4, 0},
		{"entered again", "openai", first, "m2", key, "Not tested", true, 5, 0},
		{"another provider", "anthropic", first, "m2", "", "No key", false, 5, 0},
		{"a key for the second", "openai", second, "m2", "sk-other-9876543210", "Not tested", false, 5, 1},
	} {
		form := url.Values{"provider": {c.provider}, "base_url": {c.base}, "model": {c.model}, "key": {c.key}}
		if rec := e.do(t, "dora", "POST", "/admin/ai", form, nil); rec.Code != http.StatusSeeOther {
			t.Fatalf("%s: save %d", c.name, rec.Code)
		}
		b := e.do(t, "dora", "GET", "/admin/ai", nil, nil).Body.String()
		if !strings.Contains(b, `">`+c.tag+`</span>`) || strings.Contains(b, "…6789") != c.kept {
			t.Errorf("%s: want the state %s, the key's ending %v:\n%s", c.name, c.tag, c.kept, between(b, "<h2>AI provider</h2>", "</form>"))
		}
		e.do(t, "dora", "POST", "/admin/ai/test", url.Values{}, nil)
		if len(*gotFirst) != c.first || len(*gotSecond) != c.second {
			t.Errorf("%s: %d and %d calls, want %d and %d", c.name, len(*gotFirst), len(*gotSecond), c.first, c.second)
		}
	}
	for _, k := range *gotFirst {
		if k != "Bearer "+key {
			t.Errorf("the first address got %q", k)
		}
	}
	for _, k := range *gotSecond {
		if k != "Bearer sk-other-9876543210" {
			t.Errorf("the second address got %q", k)
		}
	}
	// Admin › Activity names the address of each save
	l, _, err := e.srv.Store.DB().AuditQuery(db.AuditFilter{Action: "settings.ai", Limit: 2})
	if err != nil || len(l) != 2 {
		t.Fatalf("%v %v", l, err)
	}
	if l[0].Detail != "openai "+second+" m2 key …3210" || l[1].Detail != "anthropic "+first+" m2 key removed" {
		t.Errorf("activity: %q, %q", l[0].Detail, l[1].Detail)
	}
}
