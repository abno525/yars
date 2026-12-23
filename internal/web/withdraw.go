package web

import (
	"slices"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// withdrawFields are the Type and Duplicate of fields of a Withdraw form.
type withdrawFields struct {
	Types   []option // workflow.WithdrawTypes
	Targets []option // the findings a duplicate may name
	Dup     bool     // the type picked is Duplicate: Duplicate of counts
}

// wfWithdrawn is the banner of a withdrawn finding: who, as what and why.
type wfWithdrawn struct {
	By, Reason, Label string
	Dup, DupURL       string // the finding a duplicate repeats; no URL when it is gone
}

// withdrawFieldsFor are the fields of the Withdraw form of ref. A list that
// cannot be read is logged and empty: the bar is not held up by it.
func (s *Server) withdrawFieldsFor(ref store.FindingRef) *withdrawFields {
	f := &withdrawFields{}
	for _, t := range workflow.WithdrawTypes {
		f.Types = append(f.Types, option{Value: t, Label: workflow.WithdrawLabel(t)})
	}
	var err error
	if f.Targets, err = s.withdrawTargets(ref.EngID, ref.F.Meta.ID); err != nil {
		s.log().Error("workflow bar: the findings are not read", "eng", ref.EngID, "finding", ref.F.Meta.ID, "err", err)
	}
	return f
}

// withdrawTargets are eng's findings that are not withdrawn, without except
// (an ID; "" leaves none out), in ID order. The value is the folder.
func (s *Server) withdrawTargets(eng, except string) ([]option, error) {
	rows, err := s.Index.Rows(index.Query{EngID: eng})
	if err != nil {
		return nil, err
	}
	var out []option
	for _, r := range rows {
		if r.ID != except {
			out = append(out, option{Value: r.Dir, Label: r.ID + " · " + r.Title})
		}
	}
	return out, nil
}

// pick selects the type and the other finding of a form that was refused. One
// that is not offered (withdrawn meanwhile) stays unpicked.
func (f *withdrawFields) pick(typ, dup string) {
	f.Dup = typ == workflow.Duplicate
	for i := range f.Types {
		f.Types[i].On = f.Types[i].Value == typ
	}
	for i := range f.Targets {
		f.Targets[i].On = f.Dup && f.Targets[i].Value == dup
	}
}

// offered is typ and dup as a refused form is given back: a type there is,
// and a target that can be a folder; "" for anything else.
func offered(typ, dup string) (string, string) {
	if !slices.Contains(workflow.WithdrawTypes, typ) {
		typ = ""
	}
	if !store.ValidID(dup) || len(dup) > 255 {
		dup = ""
	}
	return typ, dup
}

// withdrawnAs is the type a list row shows under its title ("" when the
// finding is not withdrawn, or was before there were types).
func withdrawnAs(m *finding.Meta) string {
	if m == nil || m.Withdrawn == nil {
		return ""
	}
	return workflow.WithdrawLabel(m.Withdrawn.Type)
}

// withdrawnView is the banner of w. The other finding is looked up by its ID,
// also a withdrawn one, which no list of the index has without asking.
func (s *Server) withdrawnView(eng string, w *finding.Withdrawal) *wfWithdrawn {
	if w == nil {
		return nil
	}
	v := &wfWithdrawn{By: w.By, Reason: w.Reason, Label: workflow.WithdrawLabel(w.Type), Dup: w.DuplicateOf}
	if v.Dup != "" {
		if ref, err := s.Store.Finding(eng, v.Dup); err == nil && ref.F.Meta.ID == v.Dup {
			v.DupURL = findingURL(eng, ref.Dir)
		}
	}
	return v
}
