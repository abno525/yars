package store

import (
	"path"
	"reflect"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/finding"
)

// partAttachments names a change to a finding's files other than
// finding.md in finding.updated.
const partAttachments = "Attachments"

// changedParts lists what differs between two versions of a finding: front
// matter parts first, then sections (in the new file's order, removed ones
// last).
func changedParts(old, cur *finding.Finding) []string {
	var out []string
	om, nm := old.Meta, cur.Meta
	if om.Title != nm.Title {
		out = append(out, "Title")
	}
	if om.Severity != nm.Severity || om.SeverityReason != nm.SeverityReason {
		out = append(out, "Severity")
	}
	if om.CVSS != nm.CVSS || !reflect.DeepEqual(om.CVSSReasons, nm.CVSSReasons) {
		out = append(out, "CVSS")
	}
	if !reflect.DeepEqual(om.Details, nm.Details) {
		out = append(out, "Details")
	}
	if !reflect.DeepEqual(om.Assets, nm.Assets) {
		out = append(out, "Assets")
	}
	if om.Author != nm.Author {
		out = append(out, "Author")
	}
	if !SameNames(om.CoAuthors, nm.CoAuthors) {
		out = append(out, "Co-authors")
	}
	if !SameNames(om.FoundBy, nm.FoundBy) {
		out = append(out, "Found by")
	}
	if !om.References.Equal(nm.References) {
		out = append(out, "Classification")
	}
	if om.RetestResult != nm.RetestResult {
		out = append(out, "Retest result")
	}
	for _, sec := range cur.Sections {
		if b, ok := old.Section(sec.Name); !ok || b != sec.Body {
			out = append(out, sec.Name)
		}
	}
	for _, sec := range old.Sections {
		if _, ok := cur.Section(sec.Name); !ok {
			out = append(out, sec.Name)
		}
	}
	return out
}

// updatedEvent is the finding.updated event of an edit of ref (as it is
// now) from before (nil: only other files changed).
func updatedEvent(actor string, ref FindingRef, before *finding.Finding, files bool) Event {
	ev := findingEvent(EventUpdated, actor, ref)
	if before != nil {
		ev.Changed = changedParts(before, ref.F)
		was := before.Meta.FinderNames()
		for _, n := range ev.Finders {
			if !slices.Contains(was, n) {
				ev.Credited = append(ev.Credited, n)
			}
		}
	}
	if files {
		ev.Changed = append(ev.Changed, partAttachments)
	}
	return ev
}

// filesEvent is the finding.updated event of a commit of files (data-dir
// paths with their previous content) touching ref, whose file is fp.
func filesEvent(actor string, ref FindingRef, fp string, prev, files map[string][]byte) Event {
	var old *finding.Finding
	if b, ok := files[fp]; ok {
		if o, err := finding.Parse(prev[fp]); err == nil {
			old = o
		}
		if cur, err := finding.Parse(b); err == nil {
			cur.Meta.Status, cur.Meta.Reviewers = ref.F.Meta.Status, ref.F.Meta.Reviewers
			ref.F = cur
		}
	}
	other := false
	for p := range files {
		if p != fp && strings.HasPrefix(p, path.Dir(fp)+"/") {
			other = true
		}
	}
	return updatedEvent(actor, ref, old, other)
}
