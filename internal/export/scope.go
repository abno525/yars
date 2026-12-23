package export

import (
	"fmt"
	"strings"

	"github.com/abno525/yars/internal/store"
)

// scopeLists are the engagement's targets and what is out of scope, each a
// table under a heading of its own (h2 in the report, h1 in the plain
// documents); an empty list prints nothing. A target is text, never a link.
func (in Input) scopeLists(heading string) string {
	var b strings.Builder
	for _, l := range []struct {
		title Word
		rows  []store.ScopeTarget
	}{{wTargets, in.Scope.Targets}, {wOutOfScope, in.Scope.OutOfScope}} {
		if len(l.rows) == 0 {
			continue
		}
		fmt.Fprintf(&b, "<%s>%s</%[1]s>\n"+`<table class="rp-targets"><thead><tr><th>%[3]s</th><th>%[4]s</th></tr></thead><tbody>`+"\n",
			heading, esc(in.t(l.title)), esc(in.t(wTarget)), esc(in.t(wTargetNote)))
		for _, r := range l.rows {
			fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td></tr>\n", esc(r.Target), esc(r.Note))
		}
		b.WriteString("</tbody></table>\n")
	}
	return b.String()
}
