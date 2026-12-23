package finding

import (
	"strings"
	"testing"
)

func TestAssetsParseAndSet(t *testing.T) {
	src := "---\nid: F-001\ntitle: XSS\n# keep me\nassets:\n    - host: app.example\n      url: https://app.example/search\n      port: 443\n      note: main box\n      result: not_fixed\n---\n\n## Impact\n\nx\n"
	f, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Meta.Assets) != 1 {
		t.Fatalf("assets %+v", f.Meta.Assets)
	}
	a := f.Meta.Assets[0]
	if a.Host != "app.example" || a.URL != "https://app.example/search" || a.Port != "443" || a.Note != "main box" || a.Result != "not_fixed" {
		t.Fatalf("asset %+v", a)
	}
	if _, ok := f.Meta.Extra["assets"]; ok {
		t.Fatal("assets also in Extra")
	}
	// unchanged: byte-identical
	if string(f.Bytes()) != src {
		t.Fatalf("round trip changed:\n%s", f.Bytes())
	}
	if err := f.SetMeta("assets", []Asset{{Host: "a.example"}, {URL: "https://b.example/", Port: "8443", Result: "fixed"}}); err != nil {
		t.Fatal(err)
	}
	out := string(f.Bytes())
	if !strings.Contains(out, "# keep me") || !strings.Contains(out, "host: a.example") || strings.Contains(out, "note:") || strings.Count(out, "result:") != 1 {
		t.Fatalf("set:\n%s", out)
	}
	g, err := Parse(f.Bytes())
	if err != nil || len(g.Meta.Assets) != 2 || g.Meta.Assets[1].Port != "8443" || g.Meta.Assets[1].Result != "fixed" {
		t.Fatalf("reparse %+v %v", g.Meta.Assets, err)
	}
	if err := g.SetMeta("assets", nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(g.Bytes()), "assets") {
		t.Fatalf("not removed:\n%s", g.Bytes())
	}
}

func TestAssetKey(t *testing.T) {
	a := Asset{Host: "App.Example ", URL: "https://app.example/x", Port: "443", Note: "n1"}
	b := Asset{Host: "app.example", URL: "https://app.example/x", Port: "443", Note: "other", Result: "fixed"}
	if a.Key() != b.Key() {
		t.Fatalf("%q != %q", a.Key(), b.Key())
	}
	if a.Key() == (Asset{Host: "app.example", Port: "80"}).Key() {
		t.Fatal("different assets share a key")
	}
}

// An asset's result is one of RetestResults; any other text is none.
func TestAssetOutcome(t *testing.T) {
	for _, r := range RetestResults {
		if got := (Asset{Host: "a.example", Result: r}).Outcome(); got != r {
			t.Errorf("%s: got %q", r, got)
		}
	}
	for _, r := range []string{"", "maybe", "Fixed"} {
		if got := (Asset{Host: "a.example", Result: r}).Outcome(); got != "" {
			t.Errorf("%q: got %q", r, got)
		}
	}
}

// 1.0 took any value under a key of an asset it did not know: a file that has
// a list or a mapping as an asset's result still reads. It is no result, and
// other edits keep its lines.
func TestAssetResultNoText(t *testing.T) {
	for name, value := range map[string]string{
		"list":        "\n        - fixed\n",
		"flow list":   " [fixed]\n",
		"mapping":     "\n        api: fixed\n",
		"another key": " *list\n",
	} {
		t.Run(name, func(t *testing.T) {
			in := "---\nid: F-001\ntitle: SQLi # owner note\nold: &list [fixed]\nassets:\n    - host: a.example\n      result:" + value + "      note: n\n    - host: b.example\nauthor: alice\n---\n\n## Impact\n\nText.\n"
			f, err := Parse([]byte(in))
			if err != nil {
				t.Fatal(err)
			}
			as := f.Meta.Assets
			if len(as) != 2 || as[0].Host != "a.example" || as[0].Note != "n" || as[1].Host != "b.example" || as[0].Outcome() != "" {
				t.Fatalf("%+v", as)
			}
			if as[0].Result == "" {
				t.Error("it reads as a row without the key")
			}
			if err := f.SetMeta("author", "bob"); err != nil {
				t.Fatal(err)
			}
			if got, want := string(f.Bytes()), strings.Replace(in, "alice", "bob", 1); got != want {
				t.Fatalf("another key: got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
	// every other field is as strict as before
	if _, err := Parse([]byte("---\nid: F-001\nassets:\n    - host: [a]\n---\n")); err == nil {
		t.Error("a list as the host is taken")
	}
}
