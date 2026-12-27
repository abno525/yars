package web

import (
	"errors"
	"io/fs"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/store"
)

// structList is one editable list of Admin › Structure.
type structList struct {
	Key, Field, Title, Placeholder string
	Items                          []structItem
	New                            string // typed, not added yet
}

type structItem struct {
	Value    string
	Was      string // the name on disk this row had; "" = added
	Used     string // "" = not counted
	Locked   bool   // a CVSS rating: can't be renamed or removed
	Last     bool
	Sev      bool // shows its colour
	Appendix bool // a report section that prints after the findings
}

type structMetric struct {
	Key, Name  string
	Values     []cvss.Value
	Std, Was   string // the standard as edited; as saved ("" = none)
	NonStd     int
	HasStdData bool
}

type structView struct {
	Lists    []structList
	Metrics  []structMetric
	Version  string   // the CVSS version Metrics are of
	Versions []string // the ones to pick from
	Changes  string
	Error    string
	Saved    string // commit of the last save
	Base     string // hash of config.yaml the page was made from
}

// the lists, in page order: form field, title
var structLists = []struct{ key, field, title, placeholder string }{
	{"section", "section", "Sections", "New section"},
	{"detail", "detail", "Details rows", "New details row"},
	{"severity", "severity", "Severities", "New severity"},
	{"report", "report", "Report sections", "New report section"},
}

func (s *Server) routesAdminStructure(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/structure", s.adminOnly(s.structurePage))
	mux.HandleFunc("POST /admin/structure", s.adminOnly(s.structurePost))
}

func listOf(c config.Config, key string) []string {
	switch key {
	case "section":
		return c.Sections
	case "detail":
		return c.DetailsRows
	case "severity":
		return c.Severities
	}
	return c.ReportSections
}

func setList(c *config.Config, key string, v []string) {
	switch key {
	case "section":
		c.Sections = v
	case "detail":
		c.DetailsRows = v
	case "severity":
		c.Severities = v
	default:
		c.ReportSections = v
	}
}

// structWas holds, per list key and beside the list, the name each row had
// when the page was made ("" = none: an added row). It is what tells a
// rename from a removal with an addition. Under tickKey it holds, beside the
// report sections, which rows are ticked as an appendix ("" = not): two rows
// can have one name until the save is refused, so the name does not tell.
type structWas map[string][]string

const tickKey = "appendix"

// tickOf is a row's entry under tickKey.
func tickOf(on bool) string {
	if on {
		return "on"
	}
	return ""
}

// structFromForm reads the edited structure (empty names dropped) and each
// row's original name as posted, read as pairs so a dropped row takes its
// original with it. A form without the originals has none. A ticked appendix is
// posted as the number of its row: the row's name can be another by now. The
// appendices of the result are for the save; the page goes by the rows.
func structFromForm(form url.Values, cur config.Config) (config.Config, structWas) {
	c := cur
	c.Appendices = nil
	was := structWas{}
	for _, l := range structLists {
		var v, w []string
		orig := form["was_"+l.field]
		if len(orig) != len(form[l.field]) {
			orig = nil
		}
		for i, x := range form[l.field] {
			if x = strings.TrimSpace(x); x != "" {
				v = append(v, x)
				if orig != nil {
					w = append(w, strings.TrimSpace(orig[i]))
				} else {
					w = append(w, "")
				}
				if l.key == "report" {
					on := slices.Contains(form["appendix"], strconv.Itoa(i))
					if on {
						c.Appendices = append(c.Appendices, x)
					}
					was[tickKey] = append(was[tickKey], tickOf(on))
				}
			}
		}
		setList(&c, l.key, v)
		was[l.key] = w
	}
	c.CVSS.Version = form.Get("version")
	if c.CVSS.Version == "" {
		c.CVSS.Version = cur.CVSS.Version
	}
	c.CVSS.Standard = standardFromForm(form, c.CVSS.Version, cur.CVSS)
	return c, was
}

// standardFromForm reads the usual values of version. A form drawn in it has
// them. Another one was drawn before the version was picked: at the version on
// disk (cur) its values are shown again, at any other a value that means the
// same there stays and the rest starts at the version's own.
func standardFromForm(form url.Values, version string, cur config.CVSSConfig) map[string]string {
	if cvss.MetricsOf(version) == nil { // a version this build does not have: refused by a save, drawn as cur's
		version = cur.Version
	}
	drawn := form.Get("drawn")
	if drawn == "" {
		drawn = cur.Version
	}
	if drawn != version && version == cur.Version {
		return maps.Clone(cur.Standard)
	}
	std := map[string]string{}
	if drawn != version {
		std = config.DefaultStandard(version)
	}
	for _, m := range cvss.MetricsOf(version) {
		switch v := form.Get("std_" + m.Key); {
		case v == "-":
			delete(std, m.Key)
		case v != "" && (drawn == version || cvss.Valid(version, m.Key, v)):
			std[m.Key] = v
		}
	}
	return std
}

// cleanWas is was with only the originals that can be one, against the
// structure on disk. The names come from the client, so a row is a rename
// (original differs from its name) only when the original is a name on disk
// that one row alone claims, and it is not a locked rating severity. That
// counts also when another row has one of the two names: such a save is
// refused (store.SaveStructure), and the page keeps what each row was until
// then. Any other row is itself when its name is on disk and no other row
// claims it, and added ("") when not. The ticks are was's, or c's appendices
// when was has none (a page nobody edited).
func cleanWas(c config.Config, was structWas, disk config.Config) structWas {
	out := structWas{}
	for _, l := range structLists {
		names, on := listOf(c, l.key), listOf(disk, l.key)
		claims := map[string]int{}
		for i := range names {
			if i < len(was[l.key]) {
				claims[was[l.key][i]]++
			}
		}
		w := make([]string, len(names))
		for i, x := range names {
			o := ""
			if i < len(was[l.key]) {
				o = was[l.key][i]
			}
			locked := l.key == "severity" && slices.Contains(config.RatingSeverities, o)
			switch {
			case o != "" && slices.Contains(on, o) && claims[o] == 1 && !locked:
				w[i] = o
			case slices.Contains(on, x) && (o == x || claims[x] == 0):
				w[i] = x
			}
		}
		out[l.key] = w
	}
	ticks := was[tickKey]
	if len(ticks) != len(c.ReportSections) {
		ticks = make([]string, len(c.ReportSections))
		for i, x := range c.ReportSections {
			ticks[i] = tickOf(c.Appendix(x))
		}
	}
	out[tickKey] = ticks
	return out
}

// renamesOf is the renames (old → new) of each list: the rows whose
// original differs from their name. was must be clean (cleanWas).
func renamesOf(c config.Config, was structWas) store.StructureNames {
	of := func(key string) map[string]string {
		out := map[string]string{}
		for i, x := range listOf(c, key) {
			if o := was[key][i]; o != "" && o != x {
				out[o] = x
			}
		}
		return out
	}
	return store.StructureNames{Sections: of("section"), Details: of("detail"), Severities: of("severity"), Reports: of("report")}
}

// applyOp moves, removes or adds one list item, with its original name and its
// tick. An added one is not ticked.
func applyOp(c *config.Config, was structWas, op string, form url.Values) {
	parts := strings.Split(op, ":")
	if len(parts) < 2 {
		return
	}
	key := parts[1]
	if !slices.ContainsFunc(structLists, func(l struct{ key, field, title, placeholder string }) bool { return l.key == key }) {
		return
	}
	v := slices.Clone(listOf(*c, key))
	beside := []string{key} // what was holds beside the list
	if key == "report" {
		beside = append(beside, tickKey)
	}
	if parts[0] == "add" {
		x := strings.TrimSpace(form.Get("new_" + key))
		form.Del("new_" + key) // its box is drawn empty again
		if x != "" {
			v = append(v, x)
			for _, k := range beside {
				was[k] = append(was[k], "")
			}
		}
		setList(c, key, v)
		return
	}
	if len(parts) != 3 {
		return
	}
	i, err := strconv.Atoi(parts[2])
	if err != nil || i < 0 || i >= len(v) {
		return
	}
	switch parts[0] {
	case "up":
		if i > 0 {
			v[i-1], v[i] = v[i], v[i-1]
			for _, k := range beside {
				w := was[k]
				w[i-1], w[i] = w[i], w[i-1]
			}
		}
	case "down":
		if i+1 < len(v) {
			v[i+1], v[i] = v[i], v[i+1]
			for _, k := range beside {
				w := was[k]
				w[i+1], w[i] = w[i], w[i+1]
			}
		}
	case "del":
		if key != "severity" || !slices.Contains(config.RatingSeverities, v[i]) {
			v = slices.Delete(v, i, i+1)
			for _, k := range beside {
				was[k] = slices.Delete(was[k], i, i+1)
			}
		}
	}
	setList(c, key, v)
}

// changesOf counts what differs from the saved structure: per list the
// larger of names added and removed (a rename counts once), or one for a
// new order; plus each report section that became an appendix or is none any
// more, under a new name too; plus each metric whose standard moved, or one
// for another CVSS version. was is b's, clean (cleanWas).
func changesOf(a, b config.Config, was structWas) int {
	n := 0
	for _, l := range structLists {
		x, y := listOf(a, l.key), listOf(b, l.key)
		add, del := 0, 0
		for _, v := range y {
			if !slices.Contains(x, v) {
				add++
			}
		}
		for _, v := range x {
			if !slices.Contains(y, v) {
				del++
			}
		}
		switch {
		case add > 0 || del > 0:
			n += max(add, del)
		case !slices.Equal(x, y):
			n++
		}
	}
	for i, o := range was["report"] {
		if was[tickKey][i] != tickOf(o != "" && a.Appendix(o)) {
			n++
		}
	}
	if a.CVSS.Version != b.CVSS.Version {
		return n + 1 // its usual values are of other metrics
	}
	for _, m := range cvss.MetricsOf(b.CVSS.Version) {
		if a.CVSS.Standard[m.Key] != b.CVSS.Standard[m.Key] {
			n++
		}
	}
	return n
}

// diskStructure is the structure as config.yaml has it now (also after an edit
// by hand) and a hash of the file's bytes: the base a save must match.
func (s *Server) diskStructure() (config.Config, string) {
	dir := s.Store.Repo().Dir
	c := s.conf()
	raw, err := os.ReadFile(config.ConfigPath(dir))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.log().Error("structure: config.yaml is not read", "err", err)
		return c, ""
	}
	// loaded after the bytes were hashed: at worst newer than the base,
	// which makes a save a conflict, never an overwrite
	if l, err := config.Load(dir); err != nil {
		s.log().Error("structure: config.yaml does not load", "err", err)
	} else {
		c.Sections, c.DetailsRows, c.Severities, c.ReportSections, c.Appendices, c.CVSS = l.Sections, l.DetailsRows, l.Severities, l.ReportSections, l.Appendices, l.CVSS
	}
	return c, store.BodyHash(string(raw))
}

// structureView shows the edited structure c against the saved one, each
// row with its original name and tick (was, cleaned here; nil = no row was
// renamed, and the ticks are c's appendices). A version this build does not
// have is shown as the saved one: the page's next Save sends what it shows.
func (s *Server) structureView(c, saved config.Config, was structWas) (structView, error) {
	if cvss.MetricsOf(c.CVSS.Version) == nil {
		c.CVSS.Version = saved.CVSS.Version
	}
	was = cleanWas(c, was, saved)
	v := structView{Version: c.CVSS.Version, Versions: cvss.Versions()}
	if n := changesOf(saved, c, was); n > 0 {
		v.Changes = plural(n, "change")
	}
	// counts only: the page names no finding from here
	rows, err := s.Index.Rows(index.Query{Visible: store.Everywhere()})
	if err != nil {
		return v, err
	}
	sevUse, detUse := map[string]int{}, map[string]int{}
	nonStd := map[string]int{}
	for _, r := range rows {
		sevUse[r.Severity]++
		if r.Meta == nil {
			continue
		}
		for k, x := range r.Meta.Details {
			if strings.TrimSpace(x) != "" {
				detUse[k]++
			}
		}
		if vec, err := cvss.Parse(r.Meta.CVSS); err == nil {
			for _, m := range vec.Metrics() {
				if c.NonStandard(vec, m.Key) {
					nonStd[m.Key]++
				}
			}
		}
	}
	for _, l := range structLists {
		sl := structList{Key: l.key, Field: l.field, Title: l.title, Placeholder: l.placeholder}
		items := listOf(c, l.key)
		for i, x := range items {
			it := structItem{Value: x, Was: was[l.key][i], Last: i == len(items)-1}
			switch l.key {
			case "severity":
				it.Used, it.Sev = strconv.Itoa(sevUse[x]), true
				it.Locked = slices.Contains(config.RatingSeverities, x)
			case "detail":
				it.Used = strconv.Itoa(detUse[x])
			case "report":
				it.Appendix = was[tickKey][i] != ""
			}
			sl.Items = append(sl.Items, it)
		}
		v.Lists = append(v.Lists, sl)
	}
	savedStd := saved.CVSS.StandardOf(c.CVSS.Version)
	for _, m := range cvss.MetricsOf(c.CVSS.Version) {
		v.Metrics = append(v.Metrics, structMetric{Key: m.Key, Name: m.Name, Values: m.Values, Std: c.CVSS.Standard[m.Key],
			Was: savedStd[m.Key], NonStd: nonStd[m.Key]})
	}
	return v, nil
}

// structureRender shows the edited structure c against disk (config.yaml
// as it is), with base the hash the page's save is checked against.
func (s *Server) structureRender(w http.ResponseWriter, r *http.Request, status int, c, disk config.Config, was structWas, base, errMsg, saved string) {
	s.adminPage(w, r, "structure", status, func(p *page) error {
		v, err := s.structureView(c, disk, was)
		if err != nil {
			return err
		}
		v.Error, v.Saved, v.Base = errMsg, saved, base
		for i := range v.Lists {
			v.Lists[i].New = strings.TrimSpace(r.PostForm.Get("new_" + v.Lists[i].Key))
		}
		p.Admin.Structure = v
		return nil
	})
}

func (s *Server) structurePage(w http.ResponseWriter, r *http.Request) {
	saved := r.URL.Query().Get("saved")
	if !isHexID(saved) {
		saved = ""
	}
	disk, base := s.diskStructure()
	s.structureRender(w, r, http.StatusOK, disk, disk, nil, base, "", saved)
}

func isHexID(h string) bool {
	if len(h) < 7 || len(h) > 40 {
		return false
	}
	for _, c := range h {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

func (s *Server) structurePost(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	disk, _ := s.diskStructure()
	c, was := structFromForm(r.PostForm, disk)
	base := r.PostForm.Get("base") // the page's, kept through moves and adds
	op := r.PostForm.Get("op")
	if op != "save" {
		applyOp(&c, was, op, r.PostForm)
		s.structureRender(w, r, http.StatusOK, c, disk, was, base, "", "")
		return
	}
	// a name typed and not added yet is meant too
	for _, l := range structLists {
		applyOp(&c, was, "add:"+l.key, r.PostForm)
	}
	// what is refused names the engagements this admin sees
	u := auth.UserFrom(r.Context())
	sees, err := s.Store.SeenBy(u)
	if err != nil {
		s.fail(w, err)
		return
	}
	// the renames of this save: the rows that kept their identity under a
	// new name, and nothing else
	saved, err := s.Store.SaveStructure(store.StructureChange{Was: disk, Now: c, Base: base, Renames: renamesOf(c, cleanWas(c, was, disk))}, u)
	var stopped *store.RenameStopped
	switch {
	case errors.As(err, &stopped):
		now, nowBase := s.diskStructure()
		s.structureRender(w, r, http.StatusInternalServerError, now, now, nil, nowBase,
			"Renamed in "+plural(saved.Findings, "finding")+"; then: "+s.structureStop(stopped.Err, u.Username, sees), "")
	case errors.Is(err, store.ErrConflict):
		// the page shows the edits against the file as it is now; saving
		// again overwrites it knowingly
		now, nowBase := s.diskStructure()
		// (a row whose original is gone from the new file reads as added)
		s.structureRender(w, r, http.StatusConflict, c, now, was, nowBase, "The structure changed since you read it", "")
	case err != nil:
		msg := strings.TrimPrefix(s.structureStop(err, u.Username, sees), "config: ")
		s.structureRender(w, r, http.StatusBadRequest, c, disk, was, base, msg, "")
	default:
		http.Redirect(w, r, "/admin/structure?saved="+saved.Head[:min(7, len(saved.Head))], http.StatusSeeOther)
	}
}
