package web

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/export"
)

// destRow is a destination in the editor's table.
type destRow struct {
	ID, Name, Sub, Kind, Key string
	Service, Marks, Editing  bool
}

// destForm is the destination editor.
type destForm struct {
	New                                                        bool
	ID, Name, Type, Format, Template, BaseURL, Space, ParentID string
	Project, IssueType, UserEnv, TokenEnv, Script, Extension   string
	Complete, Reported, Marks                                  bool
	Attachments                                                bool // jira's; ticked in a form that is not yet one
	// MarksFor is the kind of destination ("file", "service") the Marks box
	// is shown for: saved as the other kind, the box counts for nothing
	MarksFor string
	Error    string
}

// markKind is the kind of destination that decides whether it marks findings
// reported when its file does not say: a service does, a file does not.
func markKind(ex export.Exporter) string {
	if ex.Service() {
		return "service"
	}
	return "file"
}

type destSetup struct {
	Rows        []destRow
	Form        destForm
	Types       []option
	Formats     []string // pandoc's
	DataFormats []string
}

var destTypes = []option{{Value: "pandoc", Label: "pandoc"}, {Value: "confluence", Label: "confluence"}, {Value: "jira", Label: "jira"}, {Value: "script", Label: "script"}, {Value: "data", Label: "data"}}

var pandocFormats = []string{"pdf", "docx", "odt", "html", "markdown"}

func (s *Server) routesExportSetup(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/export/setup", s.destPage)
	mux.HandleFunc("POST /e/{eng}/export/setup", s.destSave)
	mux.HandleFunc("POST /e/{eng}/export/setup/delete", s.destDelete)
}

// setupBase is the editor's page for a director; ok false: answered.
func (s *Server) setupBase(w http.ResponseWriter, r *http.Request) (*page, bool) {
	if s.Export == nil {
		http.NotFound(w, r)
		return nil, false
	}
	p, err := s.exportPage(r, nil)
	if err != nil {
		s.fail(w, err)
		return nil, false
	}
	if !p.Director { // a destination is every engagement's
		http.Error(w, "only a director can edit destinations", http.StatusForbidden)
		return nil, false
	}
	p.ExportV.Setup.Types, p.ExportV.Setup.Formats, p.ExportV.Setup.DataFormats = destTypes, pandocFormats, export.DataFormats
	return p, true
}

// formOfExporter fills the editor from a destination.
func formOfExporter(ex export.Exporter) destForm {
	f := destForm{ID: ex.ID, Name: ex.Name, Type: ex.Type, Format: ex.Format, Template: ex.Template, Script: ex.Script, Extension: ex.Extension,
		Complete: slices.Contains(ex.Statuses, "complete"), Reported: slices.Contains(ex.Statuses, "reported"), Marks: ex.Marks(), MarksFor: markKind(ex),
		Attachments: ex.Jira == nil || ex.Jira.Attachments}
	if c := ex.Confluence; c != nil {
		f.BaseURL, f.Space, f.ParentID, f.UserEnv, f.TokenEnv = c.BaseURL, c.Space, c.ParentID, c.UserEnv, c.TokenEnv
	}
	if j := ex.Jira; j != nil {
		f.BaseURL, f.Project, f.IssueType, f.UserEnv, f.TokenEnv = j.BaseURL, j.Project, j.IssueType, j.UserEnv, j.TokenEnv
	}
	return f
}

// newDestForm is the editor for a new destination: a file, which does not
// mark findings reported unless the box is ticked. Saved as a service,
// it marks (destFromForm).
func newDestForm() destForm {
	return destForm{New: true, Type: "pandoc", Format: "pdf", Complete: true, MarksFor: "file", Attachments: true}
}

// fillSetup lists the destinations; editing is the open one.
func (s *Server) fillSetup(p *page, editing string) {
	v := &p.ExportV
	if f := v.Setup.Form.Format; f != "" && v.Setup.Form.Type != "data" && !slices.Contains(v.Setup.Formats, f) {
		v.Setup.Formats = append(slices.Clone(v.Setup.Formats), f) // written by hand: kept
	}
	for _, ex := range v.exporters {
		row := destRow{ID: ex.ID, Name: ex.Name, Sub: destSub(ex), Kind: "file", Key: "—", Service: ex.Service(), Marks: ex.Marks(), Editing: ex.ID == editing}
		if row.Service {
			row.Kind = "service"
			if k := s.Export.Getenv(ex.TokenEnv()); k != "" {
				row.Key = ending(k)
			}
		}
		v.Setup.Rows = append(v.Setup.Rows, row)
	}
}

func (s *Server) destPage(w http.ResponseWriter, r *http.Request) {
	p, ok := s.setupBase(w, r)
	if !ok {
		return
	}
	edit := r.URL.Query().Get("edit")
	p.ExportV.Setup.Form = newDestForm()
	if ex, found := findExporter(p.ExportV.exporters, edit); found {
		p.ExportV.Setup.Form = formOfExporter(ex)
	} else {
		edit = ""
	}
	s.fillSetup(p, edit)
	s.render(w, "export_setup.html", p)
}

// destFiles are the file fields of the editor, by the type each is for.
var destFiles = map[string]string{"script": "script_file", "pandoc": "template_file"}

// destFromForm reads the editor; cur is the saved destination being
// edited (its other settings, such as pandoc args, are kept). file is the name
// of the script or the template sent with it ("" for none): it takes the place
// of the one in the field.
func destFromForm(r *http.Request, cur export.Exporter, file string) (destForm, export.Exporter) {
	v := func(k string) string { return strings.TrimSpace(r.PostForm.Get(k)) }
	f := destForm{New: v("new") == "1", ID: v("id"), Name: v("name"), Type: v("type"), Format: v("format"), Template: v("template"),
		BaseURL: v("base_url"), Space: v("space"), ParentID: v("parent_id"), Project: v("project"), IssueType: v("issue_type"),
		UserEnv: v("user_env"), TokenEnv: v("token_env"), Script: v("script"), Extension: v("extension"),
		Complete: checkedIn(r.PostForm, "status", "complete"), Reported: checkedIn(r.PostForm, "status", "reported"), Marks: v("mark_reported") == "1",
		Attachments: v("attachments") == "1"}
	switch {
	case f.Type == "data": // its list of formats is its own
		f.Format = v("data_format")
	case file != "" && f.Type == "script":
		f.Script = file
	case file != "" && f.Type == "pandoc":
		f.Template = file
	}
	ex := cur
	ex.ID, ex.Name, ex.Type = f.ID, f.Name, f.Type
	ex.Format, ex.Template, ex.Script, ex.Extension, ex.Confluence, ex.Jira = "", "", "", "", nil, nil
	if f.Type != "pandoc" {
		ex.Args = nil
	}
	env := func(val, def string) string {
		if val == "" {
			return def
		}
		return val
	}
	switch f.Type {
	case "pandoc":
		ex.Format, ex.Template = f.Format, f.Template
	case "script":
		ex.Script, ex.Extension = f.Script, f.Extension
	case "data":
		ex.Format = f.Format
	case "confluence":
		if f.BaseURL != "" {
			ex.Confluence = &export.ConfluenceConf{BaseURL: f.BaseURL, Space: f.Space, ParentID: f.ParentID,
				UserEnv: env(f.UserEnv, "CONFLUENCE_USER"), TokenEnv: env(f.TokenEnv, "CONFLUENCE_TOKEN")}
		}
	case "jira":
		ex.Jira = &export.JiraConf{BaseURL: f.BaseURL, Project: f.Project, IssueType: f.IssueType,
			UserEnv: env(f.UserEnv, "JIRA_USER"), TokenEnv: env(f.TokenEnv, "JIRA_TOKEN"), Attachments: f.Attachments}
		if cur.Jira != nil { // written by hand in the file: kept, as pandoc args are
			ex.Jira.Priorities = cur.Jira.Priorities
		}
	}
	ex.Statuses = nil
	if f.Complete {
		ex.Statuses = append(ex.Statuses, "complete")
	}
	if f.Reported {
		ex.Statuses = append(ex.Statuses, "reported")
	}
	// the box was shown for a file or for a service (mark_for). Saved as the
	// other kind (another type, an address added or taken away), it says
	// nothing: the key is left out and the kind's default holds, so a push
	// destination marks and a file does not. A form without mark_for is
	// taken at its word.
	f.MarksFor = markKind(ex)
	if was := v("mark_for"); was != "" && was != f.MarksFor {
		ex.MarkReported = nil
		f.Marks = ex.Marks()
		return f, ex
	}
	marks := f.Marks
	ex.MarkReported = &marks
	return f, ex
}

func (s *Server) destSave(w http.ResponseWriter, r *http.Request) {
	p, ok := s.setupBase(w, r)
	if !ok {
		return
	}
	if err := r.ParseMultipartForm(formMax); !errors.Is(err, http.ErrNotMultipart) && badForm(w, r, err) {
		return
	}
	file, own, err := formFile(r, destFiles[r.PostForm.Get("type")])
	if err != nil {
		s.fail(w, err)
		return
	}
	cur, found := findExporter(p.ExportV.exporters, r.FormValue("id"))
	f, ex := destFromForm(r, cur, file)
	if f.New {
		cur, found = export.Exporter{}, false
		f, ex = destFromForm(r, cur, file)
	}
	var prev *export.Exporter
	if found {
		prev = &cur
	}
	err = &export.Refused{Msg: "destination " + f.ID + " not found"}
	if f.New || found {
		err = export.SaveExporter(s.Store, prev, ex, own, p.User)
	}
	var no *export.Refused
	switch {
	case err == nil:
		http.Redirect(w, r, "/e/"+p.Eng.ID+"/export/setup?edit="+f.ID, http.StatusSeeOther)
		return
	case !errors.As(err, &no):
		s.fail(w, err)
		return
	}
	f.Error = no.Msg
	p.ExportV.Setup.Form = f
	edit := ""
	if !f.New {
		edit = f.ID
	}
	s.fillSetup(p, edit)
	s.renderStatus(w, http.StatusBadRequest, "export_setup.html", p)
}

func (s *Server) destDelete(w http.ResponseWriter, r *http.Request) {
	p, ok := s.setupBase(w, r)
	if !ok {
		return
	}
	id := r.FormValue("id")
	if _, found := findExporter(p.ExportV.exporters, id); !found || !export.IDRe.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	if err := export.DeleteExporter(s.Store, id, p.User); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/e/"+p.Eng.ID+"/export/setup", http.StatusSeeOther)
}
