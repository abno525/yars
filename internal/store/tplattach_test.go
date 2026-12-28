package store

import (
	"slices"
	"testing"

	"github.com/abno525/yars/internal/finding"
)

// What a text is without its attachments, and the names found in it.
func TestUnlinkAttachments(t *testing.T) {
	for what, c := range map[string]struct {
		text, want string
		names      []string
	}{
		"none":                 {"See [YARS](https://yars.example) and attachments/x.png.", "See [YARS](https://yars.example) and attachments/x.png.", nil},
		"a picture alone":      {"One.\n\n![a](attachments/a.png)\n\nTwo.", "One.\n\nTwo.", []string{"a.png"}},
		"two under each other": {"One.\n\n![a](attachments/a.png)\n![b](attachments/b.png)\n\nTwo.", "One.\n\nTwo.", []string{"a.png", "b.png"}},
		"two apart":            {"One.\n\n![a](attachments/a.png)\n\n![b](attachments/b.png)\n\nTwo.", "One.\n\nTwo.", []string{"a.png", "b.png"}},
		"right under a text":   {"One.\n![a](attachments/a.png)\n\nTwo.", "One.\n\nTwo.", []string{"a.png"}},
		"right above a text":   {"One.\n\n![a](attachments/a.png)\nTwo.", "One.\n\nTwo.", []string{"a.png"}},
		"under a list":         {"1. One.\n![a](attachments/a.png)\n\nTwo.", "1. One.\n\nTwo.", []string{"a.png"}},
		"a list item":          {"One:\n- ![a](attachments/a.png)\n\nTwo.", "One:\n\nTwo.", []string{"a.png"}},
		"two in a list item":   {"One:\n- ![a](attachments/a.png) ![b](attachments/b.png)\n\nTwo.", "One:\n\nTwo.", []string{"a.png", "b.png"}},
		"an item of a sublist": {"- One\n  - ![a](attachments/a.png)\n  - Two", "- One\n  - Two", []string{"a.png"}},
		"an item with a text":  {"One:\n- ![a](attachments/a.png)\n  Two.\n- Three", "One:\n- Two.\n- Three", []string{"a.png"}},
		"an item of two parts": {"One:\n1. ![a](attachments/a.png)\n\n   Two.\n2. Three", "One:\n1. Two.\n2. Three", []string{"a.png"}},
		"nothing else":         {"![a](attachments/a.png)", "", []string{"a.png"}},
		"in a line":            {"The page ![a](attachments/a.png) shows it.", "The page shows it.", []string{"a.png"}},
		"the last line":        {"One.\n\n![](attachments/a.png)", "One.", []string{"a.png"}},
		"a link":               {"See [the \\[old\\] report](attachments/r.pdf \"scan\"), page 2.", "See the \\[old\\] report, page 2.", []string{"r.pdf"}},
		"brackets":             {"One.\n\n![shot [1]](attachments/a.png)\n\nSee [the [old] report](attachments/r.pdf) [2].", "One.\n\nSee the [old] report [2].", []string{"a.png", "r.pdf"}},
		"twice, escaped":       {"[a](attachments/my\\_a.txt) [b](<attachments/my_a.txt>)", "a b", []string{"my_a.txt"}},
		"an outside address":   {"![a](https://yars.example/attachments/a.png)", "![a](https://yars.example/attachments/a.png)", nil},
		"another folder":       {"![a](attachments/../a.png)", "![a](attachments/../a.png)", nil},
	} {
		f := finding.New("", "T", "", []string{"Impact", "Remediation"})
		f.SetSection("Impact", c.text)
		f.SetSection("Remediation", "Last.")
		if got := LinkedAttachments(f); !slices.Equal(got, c.names) {
			t.Errorf("%s: names %q, want %q", what, got, c.names)
		}
		UnlinkAttachments(f)
		back, err := finding.Parse(f.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		impact, _ := back.Section("Impact")
		if last, _ := back.Section("Remediation"); SectionText(impact) != c.want || SectionText(last) != "Last." {
			t.Errorf("%s: %q and %q, want %q", what, SectionText(impact), SectionText(last), c.want)
		}
	}
}
