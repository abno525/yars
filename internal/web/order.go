package web

import (
	"errors"
	"net/http"
	"slices"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// orderView is the Report tab's Order of findings panel: every finding that is
// not withdrawn, in the order the report has it.
type orderView struct {
	URL, Base string
	Rows      []orderRow
	Saved     bool   // there is a file to reset
	ReadOnly  bool   // archived
	Error     string // why the file is not read, or why a save was refused
}

type orderRow struct {
	ID, Title, Severity string
	First, Last         bool
}

// Cols is how many columns the panel has: one is for the buttons.
func (v orderView) Cols() int {
	if v.ReadOnly {
		return 3
	}
	return 4
}

// orderPanel reads the panel of engagement eng. An order that does not parse
// is an error on the panel, with the findings by severity: a save or a reset
// repairs it.
func (s *Server) orderPanel(eng string) (orderView, error) {
	ids, base, err := s.Store.ReportOrder(eng)
	if err != nil && base == "" { // the file is not read at all
		return orderView{}, err
	}
	v := orderView{URL: "/e/" + eng + "/report/order", Base: base, Saved: base != store.BodyHash(""), ReadOnly: s.Store.Archived(eng)}
	if err != nil {
		v.Error = err.Error()
	}
	refs, err := s.Store.ListFindings(eng)
	if err != nil {
		return orderView{}, err
	}
	in := export.Input{Cfg: s.conf(), Order: ids}
	for _, ref := range refs {
		if workflow.Active(ref.F.Meta.Status) {
			in.Findings = append(in.Findings, ref.F)
		}
	}
	for i, f := range in.Ordered() {
		v.Rows = append(v.Rows, orderRow{ID: f.Meta.ID, Title: f.Meta.Title, Severity: store.SeverityOf(f.Meta), First: i == 0, Last: i == len(in.Findings)-1})
	}
	return v, nil
}

// reportOrder saves the order of the findings, or resets it, and answers the
// panel. A finding deleted since the page was read is left out.
func (s *Server) reportOrder(w http.ResponseWriter, r *http.Request) {
	eng := r.PathValue("eng")
	r.ParseForm()
	var err error
	switch r.PostForm.Get("op") {
	case "save":
		refs, lerr := s.Store.ListFindings(eng)
		if lerr != nil {
			s.fail(w, lerr)
			return
		}
		ids := slices.DeleteFunc(slices.Clone(r.PostForm["finding"]), func(id string) bool {
			return !slices.ContainsFunc(refs, func(ref store.FindingRef) bool { return ref.F.Meta.ID == id })
		})
		if err = errNoFinding; len(ids) > 0 { // none would reset it
			err = s.Store.SetReportOrder(eng, ids, r.PostForm.Get("base"), auth.UserFrom(r.Context()))
		}
	case "reset":
		err = s.Store.SetReportOrder(eng, nil, r.PostForm.Get("base"), auth.UserFrom(r.Context()))
	default:
		err = errOrderOp
	}
	status, msg := http.StatusOK, ""
	switch {
	case err == nil:
	case errors.Is(err, store.ErrConflict):
		status, msg = http.StatusConflict, "The order changed since you read it"
	case errors.Is(err, store.ErrInvalidValue), errors.Is(err, errNoFinding), errors.Is(err, errOrderOp):
		status, msg = http.StatusBadRequest, store.Refusal(err)
	default:
		s.fail(w, err)
		return
	}
	v, err := s.orderPanel(eng)
	if err != nil {
		s.fail(w, err)
		return
	}
	if msg != "" {
		v.Error = msg
	}
	s.execStatus(w, status, "eng_report.html", "order_panel", v)
}

var (
	errNoFinding = errors.New("no finding")
	errOrderOp   = errors.New("unknown op")
)
