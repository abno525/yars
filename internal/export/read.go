package export

import (
	"errors"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

// SectionErr is why the report section Name is not read.
type SectionErr struct {
	Name string
	Err  error
}

// ReadInput reads the report of refs, findings of eng: the engagement's brand
// and report sections, the order of the findings, the targets, the test
// coverage, and how to read the pictures. A part that is not read is left out,
// with its error beside it: the caller says what that stops. The testers and the
// withdrawn findings are the caller's.
func ReadInput(st *store.Store, cfg config.Config, eng store.Engagement, refs []store.FindingRef) Input {
	in := Input{Engagement: eng, Cfg: cfg}
	in.Brand, in.BrandErr = OpenBrand(BrandsDir(st.Repo().Dir), eng.Brand)
	for _, n := range cfg.ReportSections {
		body, err := st.ReportSection(eng.ID, n)
		if err != nil {
			in.ReportErrs = append(in.ReportErrs, SectionErr{n, err})
			continue
		}
		in.Report = append(in.Report, NewReportText(cfg, n, body))
	}
	in.Order, _, in.OrderErr = st.ReportOrder(eng.ID)
	in.Scope, in.ScopeErr = st.Scope(eng.ID)
	in.Coverage, in.CoverageErr = st.ReportCoverage(eng.ID)
	for _, ref := range refs {
		in.Findings = append(in.Findings, ref.F)
	}
	in.Attachment = Attachments(st, eng.ID, refs, nil)
	in.ReportAttachment = ReportAttachments(st, eng.ID, nil)
	return in
}

// Unread is why a report of in would lack a part that is there, nil when it has
// them all. A file made without one looks whole to who gets it, so none is made.
// The errors of the parts have the reason: it is for the log.
func (in Input) Unread() error {
	switch {
	case len(in.ReportErrs) > 0:
		return errors.New("the report section " + in.ReportErrs[0].Name + " cannot be read")
	case in.ScopeErr != nil:
		return errors.New("the targets cannot be read")
	case in.CoverageErr != nil:
		return errors.New("the test coverage cannot be read")
	}
	return in.unreadOrder()
}

// unreadOrder is Unread for a file of the findings alone. One finding has no
// order.
func (in Input) unreadOrder() error {
	if in.OrderErr != nil && len(in.Findings) > 1 {
		return errors.New("the order of the findings cannot be read")
	}
	return nil
}

// Attachments reads the attachments of refs, findings of eng, for a report.
// unread, when not nil, is told the ID of a finding with a file that is there
// and cannot be read; one that is not there is the finding's own gap.
func Attachments(st *store.Store, eng string, refs []store.FindingRef, unread func(id string)) func(*finding.Finding, string) ([]byte, bool) {
	dirOf := map[*finding.Finding]string{}
	for _, ref := range refs {
		dirOf[ref.F] = ref.Dir
	}
	return func(f *finding.Finding, rel string) ([]byte, bool) {
		b, err := st.ReadAttachment(eng, dirOf[f], rel)
		if err != nil && unread != nil && !errors.Is(err, store.ErrNotFound) {
			unread(f.Meta.ID)
		}
		return b, err == nil
	}
}

// ReportAttachments reads the pictures of eng's report sections for a report.
// unread, when not nil, is called for one that is there and cannot be read, as
// for Attachments.
func ReportAttachments(st *store.Store, eng string, unread func()) func(string) ([]byte, bool) {
	return func(rel string) ([]byte, bool) {
		b, err := st.ReadReportAttachment(eng, rel)
		if err != nil && unread != nil && !errors.Is(err, store.ErrNotFound) {
			unread()
		}
		return b, err == nil
	}
}
