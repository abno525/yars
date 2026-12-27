package store

import (
	"fmt"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/rules"
)

// noW is a rule that finds w and two digits in Impact.
const noW = "- id: no-w\n  target: section:Impact\n  regex_forbid: 'w\\d\\d'\n  level: %s\n  message: No w words\n"

// wParas is n paragraphs, each with a hit of noW of its own.
func wParas(n int) []string {
	var ps []string
	for i := range n {
		ps = append(ps, fmt.Sprintf("Paragraph with w%02d in it.", i+1))
	}
	return ps
}

// fixTexts counts the AI's replies by their text.
func fixTexts(t *testing.T, s *Store, fd string) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, m := range aiReplies(t, s, fd) {
		out[m.Text]++
	}
	return out
}

// A rule lists 20 results and counts the rest. A fix that takes one of the 20
// away brings the 21st into the list: it was in the text before, so the fix is
// right. That holds for a pattern and for a script, whose results before are
// those of the stored run.
func TestFixOfARuleWithMoreHitsThanListed(t *testing.T) {
	// the words w01, w02 … of the finding, a result for each
	script := "#!/bin/sh\nprintf '['\nsep=\nfor w in $(grep -o 'w[0-9][0-9]'); do\n" +
		"  printf '%s{\"message\":\"No w words\",\"target\":\"section:Impact\",\"quote\":\"%s\"}' \"$sep\" \"$w\"\n  sep=,\ndone\necho ']'\n"
	for _, c := range []struct {
		name, rule string
		n          int
	}{
		{"pattern", fmt.Sprintf(noW, "warning"), 15},
		{"pattern", fmt.Sprintf(noW, "warning"), 25},
		{"script", "- id: scr\n  script: w.sh\n  level: warning\n", 25},
	} {
		s, _, fd, _ := fixReadyWith(t, strings.Join(wParas(c.n), "\n\n"), c.rule, map[string]string{"w.sh": script}, func(v rules.Violation, _, body string) (string, error) {
			return strings.Replace(body, v.Quote, "nothing", 1), nil
		})
		fixed(t, s, fd)
		if got, want := fixTexts(t, s, fd), min(c.n, rules.MaxPerRule); got["Fixed."] != want || len(got) != 1 {
			t.Errorf("%s, %d hits: want %d fixed, replies %v", c.name, c.n, want, got)
		}
	}
	// three wordings in 23 matches: the third is past the 20 as well
	few := "Start w01 here.\n\nAll of " + strings.Repeat("w02 ", 21) + "too.\n\nEnd w03 here."
	s, _, fd, _ := fixReady(t, few, fmt.Sprintf(noW, "warning"), func(v rules.Violation, _, body string) (string, error) {
		return strings.ReplaceAll(body, v.Quote, "nothing"), nil
	})
	fixed(t, s, fd)
	if got := fixTexts(t, s, fd); got["Fixed."] != 2 || len(got) != 1 {
		t.Errorf("three wordings: %v", got)
	}
}

// A fix that takes an error of another rule away with its own problem brings
// the 21st error of that rule into its list: no new error.
func TestFixBesideARuleWithMoreHitsThanListed(t *testing.T) {
	ps := wParas(25)
	ps[0] = "Paragraph with w01 and foo in it."
	s, _, fd, _ := fixReady(t, strings.Join(ps, "\n\n"), fmt.Sprintf(noW, "error"), func(v rules.Violation, _, body string) (string, error) {
		if v.Quote == "foo" {
			return strings.Replace(body, ps[0], "Nothing in it.", 1), nil
		}
		return body, nil
	})
	fixed(t, s, fd)
	if got := fixTexts(t, s, fd); got["Fixed."] != 1 {
		t.Errorf("replies %v", got)
	}
}

// A problem that the text did not have is a new one, however many results the
// rule had before.
func TestFixWithANewHitPastTheListed(t *testing.T) {
	for _, c := range []struct{ level, quote string }{{"warning", "w01"}, {"error", "foo"}} {
		ps := wParas(25)
		ps[0] = "Paragraph with w01 and foo in it."
		s, _, fd, _ := fixReady(t, strings.Join(ps, "\n\n"), fmt.Sprintf(noW, c.level), func(v rules.Violation, _, body string) (string, error) {
			if v.Quote == c.quote {
				return strings.Replace(body, ps[0], "Paragraph with w99 in it.", 1), nil
			}
			return body, nil
		})
		fixed(t, s, fd)
		got := fixTexts(t, s, fd)
		new := 0
		for text, n := range got {
			if strings.Contains(text, "finds a new problem (w99)") || strings.Contains(text, "brings a new error (no-w") {
				new += n
			}
		}
		if new != 1 || got["Fixed."] != 0 {
			t.Errorf("%s: %v", c.level, got)
		}
	}
}
