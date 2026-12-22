package mcp

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/history"
	"github.com/abno525/yars/internal/store"
)

// diffTools show what changed in a finding, as its History page does.
var diffTools = []tool{
	{name: "diff_finding", readOnly: true, untrusted: true, desc: diffWhat + " since=signoff compares the text of your own last sign-off with the finding as it is now instead (on the server only)." + diffRest,
		required: []param{pEng, pFinding},
		optional: []param{{"commit", "a version's commit from list_history (default: the newest version)"}, {"since", "signoff: everything since your own last sign-off; not together with commit"}},
		boolArgs: []param{{"full", "the whole new text of each changed part instead of its changed lines"}},
		simple: &toolText{desc: diffWhat + diffRest,
			params: map[string]string{"since": "not part of the simple workflow: leave it out"}},
		run: diffFinding},
}

// What diff_finding does, as both workflows word it. The number is
// maxDiffLines.
const (
	diffWhat = "Show what one version of a finding changed: the newest one, or commit from list_history, compared with the version before it."
	diffRest = " The answer has added and removed (line counts) and changes: each changed part (a section, Front matter, or finding.md when the two versions cannot be compared by section) with its lines under untrusted: op is + (added), - (removed) or a space (kept), old and new are the line numbers within the part, not within finding.md (0: not on that side). A section's base is that of its text now, for update_section. One answer has at most 2000 lines, shared between the parts: kept lines far from a change are left out first (not with full), then the end of a part, and lines_more counts what is left out. When a part's first and last change are more than about 2000 lines apart, all lines between them show as removed, then as added; full gives the new text. unread: true means that the text to compare is not in the history the server reads; what changed is not known then." + theirNote
)

// maxDiffLines bounds the lines of one answer; diffContext is how many kept
// lines stay around a change when there are more.
const (
	maxDiffLines = 2000
	diffContext  = 3
)

func diffFinding(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	ref, err := s.ref(a)
	if err != nil {
		return "", err
	}
	commit, since := strings.TrimSpace(a.str("commit")), strings.TrimSpace(a.str("since"))
	switch {
	case since == "":
	case !s.flow().HasReviewers():
		return "", invalid("since is not part of the simple workflow")
	case since != "signoff":
		return "", invalid("since takes signoff only")
	case commit != "":
		return "", invalid("give commit or since, not both")
	case s.Store.DB() == nil:
		return "", store.ErrNoDB // sign-offs are the server's
	}
	signed := ""
	if since != "" {
		// the caller's own: no argument names an account
		if signed, err = s.Store.SignedOff(ref.EngID, ref.F.Meta.ID, u.Username); err != nil {
			return "", err
		}
		if signed == "" || store.SameContent(signed, ref.Full) {
			return "", invalid("you have no sign-off of another version of this finding")
		}
	}
	vs, err := s.versionsOf(ref)
	if err != nil {
		return "", err
	}
	if len(vs) == 0 { // on a clone: a new folder
		return "", refuse("not_found", "no version of this finding is committed yet")
	}
	var before, after []byte
	unread := false
	if since != "" {
		// found by its content, never by a commit's time, as History does
		if before = store.SignedText(vs, signed); before != nil {
			after = s.Store.HeadText(ref, vs[0].Raw)
		}
		unread = before == nil
	} else {
		i := 0
		if commit != "" {
			if i = slices.IndexFunc(vs, func(v history.Version) bool { return v.Hash == commit }); i < 0 {
				return "", refuse("not_found", fmt.Sprintf("no version %q of this finding; see list_history", commit))
			}
		}
		commit = vs[i].Hash
		before, after, unread = vs[i].Parent, vs[i].Raw, vs[i].Unread
	}
	if unread {
		return ok(struct {
			Commit string `json:"commit,omitempty"`
			Since  string `json:"since,omitempty"`
			Unread bool   `json:"unread"`
		}{commit, since, true})
	}
	full, _ := a["full"].(bool)
	return s.diffAnswer(ref, commit, since, before, after, full)
}

// diffAnswer is the answer for the change from before to after (nil: the
// file was made, or deleted, there).
func (s *Server) diffAnswer(ref store.FindingRef, commit, since string, before, after []byte, full bool) (string, error) {
	type line struct {
		Op   string `json:"op"`
		Old  int    `json:"old"`
		New  int    `json:"new"`
		Text string `json:"text"`
	}
	type change struct {
		Part    string `json:"part,omitempty"`
		Added   int    `json:"added"`
		Removed int    `json:"removed"`
		Base    string `json:"base,omitempty"` // a section's as it is now
		Theirs  struct {
			Part  string `json:"part,omitempty"` // a section the configuration does not name
			Lines []line `json:"lines"`
		} `json:"untrusted"`
	}
	out := struct {
		Commit    string   `json:"commit,omitempty"`
		Since     string   `json:"since,omitempty"`
		Added     int      `json:"added"`
		Removed   int      `json:"removed"`
		LinesMore int      `json:"lines_more"`
		Changes   []change `json:"changes"`
	}{Commit: commit, Since: since, Changes: []change{}}
	cs := history.Changes(before, after)
	total := 0
	for i := range cs {
		if full {
			cs[i].Lines = wholeText(cs[i].After)
		}
		total += len(cs[i].Lines)
	}
	later := 0 // the lines of the parts still to come
	for i := range cs {
		if total > maxDiffLines && !full {
			cs[i].Lines = nearChanges(cs[i].Lines)
		}
		later += len(cs[i].Lines)
	}
	room := maxDiffLines
	for i, c := range cs {
		x := change{Part: c.Name, Added: c.Added, Removed: c.Removed}
		if c.Name != history.FrontMatter && c.Name != history.WholeFile {
			x.Part, x.Theirs.Part = s.sectionOf(c.Name)
			if after != nil {
				cur, _ := ref.F.Section(c.Name)
				x.Base = store.BodyHash(cur)
			}
		}
		// a part has its share of the room, and what the later ones leave
		later -= len(c.Lines)
		lines := c.Lines[:min(len(c.Lines), max(room/(len(cs)-i), room-later))]
		room -= len(lines)
		total -= len(lines)
		x.Theirs.Lines = make([]line, 0, len(lines))
		for _, l := range lines {
			x.Theirs.Lines = append(x.Theirs.Lines, line{string(rune(l.Op)), l.Old, l.New, l.Text})
		}
		out.Added += c.Added
		out.Removed += c.Removed
		out.Changes = append(out.Changes, x)
	}
	out.LinesMore = total
	return ok(out)
}

// wholeText is text as kept lines, numbered as the new side.
func wholeText(text string) []history.Line {
	if text == "" {
		return nil
	}
	var out []history.Line
	for i, l := range strings.Split(text, "\n") {
		out = append(out, history.Line{Op: ' ', New: i + 1, Text: l})
	}
	return out
}

// nearChanges are the changed lines of ls and the kept ones at most
// diffContext lines away from one.
func nearChanges(ls []history.Line) []history.Line {
	keep := make([]bool, len(ls))
	for i, l := range ls {
		if l.Op == ' ' {
			continue
		}
		for j := max(0, i-diffContext); j <= min(len(ls)-1, i+diffContext); j++ {
			keep[j] = true
		}
	}
	var out []history.Line
	for i, l := range ls {
		if keep[i] {
			out = append(out, l)
		}
	}
	return out
}
