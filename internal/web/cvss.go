package web

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

type cvssMetric struct {
	Key, Name          string
	Label              string // Name as the calculator's rows have room for it (metricLabel)
	Head               string // the system the rows from this one on are of, "" where none starts
	Values             []cvss.Value
	Selected, Standard string
	SelectedName       string
	StandardName       string // the team standard's value name
	NonStandard        bool
	// Reason is kept for every metric (typed or stored) so a reason survives
	// toggling the metric back to standard and away again.
	Reason string
	// Cut: the stored reason was taken out of the field, since the metric
	// is no longer at the value it explains (cvssFromForm).
	Cut bool
	// Row: the editor's Reasoning table has the metric's box. It is
	// required at a non-standard value; any text, typed or stored, stays in
	// sight; with All reasons on every metric of the vector has one.
	Row bool
}

// metricLabel splits a metric's name into the system it is of, "" for none,
// and the rest: 4.0 has each impact twice, once per system.
func metricLabel(name string) (system, label string) {
	for _, system := range []string{"Vulnerable System", "Subsequent System"} {
		if label, ok := strings.CutPrefix(name, system+" "); ok {
			return system, label
		}
	}
	return "", name
}

// cutField prefixes the editor's hidden mark of a metric whose stored
// reason was taken out of its field.
const cutField = "reasoncut_"

// The editor's fields of the Severity row beside its select (severity): the
// rating the severity was picked at, the reason, and the mark of a stored
// reason taken out of it (cutField).
const (
	ratingField    = "rating"
	sevReasonField = "reason_severity"
	sevCutField    = cutField + "severity"
)

// cvssReason is a metric with a reason: required at a non-standard value,
// written by choice at the standard.
type cvssReason struct {
	Key, Metric, Standard, Value, Reason string
	NonStandard                          bool
}

// cvssView feeds both the read panel and the calculator editor.
type cvssView struct {
	// Version is the CVSS version of the vector shown, of the team without one.
	Version string
	// Switch are the versions the editor can be drawn in, while the stored
	// vector is not of the team's; nil else.
	Switch []string
	// Kept is what the switch left in the other version (leftFields), in the
	// editor's hidden fields (keptField).
	Kept                     map[string]string
	Metrics                  []cvssMetric
	Vector, Score, Rating    string
	Foreign, Error, Base     string
	SevBase                  string
	RowBases                 map[string]string // each row's base (store.CVSSRowHashes): the editor's
	Complete, HasStored, OOB bool
	Locked                   bool
	NoChat, ReadOnly         bool // no Comment (a template), or it is off (an archived engagement)
	// Tpl: a template's panel. Its severity is picked in the Template panel
	// (tpl_sev), which a save sends along instead of the finding's sevpill.
	Tpl bool
	// Unsaved: the editor as drawn is not what it opened with. Each metric
	// click draws it again with the server's values, so the browser's guard
	// sees no changed field; the form says it (data-unsaved).
	Unsaved bool
	// Opened: what the editor opened with (cvssOpened), in its form
	// (openedField), so every redraw keeps it. Save all writes nothing for
	// an editor that still holds it, also where the vector or the team's
	// standards changed since.
	Opened string
	// BadPaste is what the paste field holds when it cannot be read (Error
	// says why): it stays in the field, to be corrected, and Save refuses it
	// until it is, or the field is empty.
	BadPaste string
	// moved: the version the form was drawn in may not be written any more
	// (store.CVSSVersionOK), so the editor is drawn in the team's (Error says
	// so), which Save refuses once.
	moved bool
	// sent is the vector the form held, in its own version, and form the form
	// with its reasons under the metrics of the editor's (carriedReasons).
	sent cvss.Vector
	form url.Values
	// AllReasons: the editor's All reasons button is on. Its state rides
	// in the form (allReasonsField), so every redraw keeps it.
	AllReasons bool
	Missing    []string
	Reasons    []cvssReason
	Severity   string
	// SevWas is the severity that a template's panel was drawn with (tpl_sev):
	// one that is sent back unchanged is not saved.
	SevWas     string
	Severities []string
	// Override: the severity is set over the vector's rating, and SevReason
	// says why (store.Override). A template has none. The editor keeps a
	// reason typed there also while the rating is picked.
	Override  bool
	SevReason string
	// SevCut is the severity's Cut: its stored reason was taken out of the
	// field, since it explains another severity or rating.
	SevCut bool
	// SevRefused: Save was refused for the severity. Its field takes the
	// focus.
	SevRefused bool
	// SevPick: what the editor's Severity row offers (setSeverity).
	SevPick []string
	// ratingMoved: the severity the form sends was picked at another rating
	// than the metrics give now (a paste sent with Save).
	ratingMoved               bool
	ViewURL, EditURL, CalcURL string
	SaveURL, SeverityURL      string
	LiveURL                   string // the read panel's live refresh ("" = none: a template)
	// OutOfBand: the panel or editor is itself sent out of band (Save all's
	// answer); OOB sends the severity along
	OutOfBand bool
	Status    string // the finding's, which the editor's requests name (openedHeader)
}

// allReasonsField is the editor's hidden field of the All reasons button.
const allReasonsField = "allreasons"

// openedField is the editor's hidden field of what it opened with
// (cvssView.Opened).
const openedField = "opened"

// cvssOpened names what a calculator holds: the vector its metrics give,
// the text of each reason box (an empty box, as All reasons shows one, is
// none), and an override (over, its severity; "" for none) with its reason.
func cvssOpened(sel cvss.Vector, reasons map[string]string, over, why string) string {
	var b strings.Builder
	if !sel.Empty() {
		b.WriteString(sel.String())
	}
	for _, mt := range sel.Metrics() {
		// a text box sends its lines with CRLF
		if r := strings.TrimSpace(strings.ReplaceAll(reasons[mt.Key], "\r\n", "\n")); r != "" {
			b.WriteString("\x00" + mt.Key + "\x00" + r)
		}
	}
	if over != "" {
		b.WriteString("\x00" + store.SeverityRow + "\x00" + over + "\x00" + store.CleanSeverityReason(why))
	}
	return store.RowHash(b.String())
}

// cvssAsOpened reports whether the calculator's form holds what the editor
// opened with: the same vector, the same reasons and the same severity, all
// as the form sent them (v.sent, form). v may be drawn in another version, or
// at a rating that changed since.
func cvssAsOpened(v cvssView, form url.Values) bool {
	if v.Opened == "" {
		return false // a form without it: a draft's Restore
	}
	posted := map[string]string{}
	for _, m := range v.sent.Metrics() {
		posted[m.Key] = form.Get("reason_" + m.Key)
	}
	over := form.Get("severity")
	if over == form.Get(ratingField) {
		over = ""
	}
	return v.Opened == cvssOpened(v.sent, posted, over, form.Get(sevReasonField))
}

// HasRows reports whether the editor's Reasoning table has a row.
func (v cvssView) HasRows() bool {
	return v.Override || slices.ContainsFunc(v.Metrics, func(m cvssMetric) bool { return m.Row })
}

// sevName names the severity among the missing reasons, as a metric's name.
const sevName = "Severity"

// setSeverity puts sev into the editor's Severity row: another one than the
// rating is an override, which needs a reason. The row offers the configured
// severities, and sev also when it is none of them: the select shows what it
// sends.
func (v *cvssView) setSeverity(sev, reason string) {
	v.Severity, v.SevReason = sev, reason
	v.Override = v.Rating != "" && sev != "" && sev != v.Rating
	v.SevPick = v.Severities
	if sev != "" && !slices.Contains(v.SevPick, sev) {
		v.SevPick = append(slices.Clone(v.SevPick), sev)
	}
	v.Missing = slices.DeleteFunc(v.Missing, func(n string) bool { return n == sevName })
	if v.Override && strings.TrimSpace(reason) == "" {
		v.Missing = slices.Insert(v.Missing, 0, sevName)
	}
}

// sevDefault is the severity at rating that nobody picked: m's override when
// it was set over that rating, else the rating.
func sevDefault(m finding.Meta, rating string) (sev, reason string) {
	if was, over := store.Override(m); over && was == rating {
		return m.Severity, store.CleanSeverityReason(m.SeverityReason)
	}
	return rating, ""
}

// storedSeverity draws the Severity row as m has it at the editor's rating.
func (v *cvssView) storedSeverity(m finding.Meta) {
	v.setSeverity(sevDefault(m, v.Rating))
	_, over := store.Override(m)
	v.SevCut = over && !v.Override
}

// routesCVSS serves the CVSS panel and calculator of a finding and of a
// template (subject). A template's severity is set in its Template panel.
func (s *Server) routesCVSS(mux *http.ServeMux) {
	for _, at := range []string{"/e/{eng}/f/{fid}", "/templates/{slug}"} {
		mux.HandleFunc("GET "+at+"/cvss", s.cvssGet)
		mux.HandleFunc("GET "+at+"/cvss/edit", s.cvssEdit)
		mux.HandleFunc("POST "+at+"/cvss/calc", s.cvssCalc)
		mux.HandleFunc("POST "+at+"/cvss", s.cvssSave)
	}
	mux.HandleFunc("POST /e/{eng}/f/{fid}/severity", s.severitySave)
}

// buildCVSS renders sel (selected metric values) and reasons into a view.
func (s *Server) buildCVSS(x subject, sel cvss.Vector, reasons map[string]string) cvssView {
	m := x.F.Meta
	cfg := s.conf()
	base := x.url()
	v := cvssView{
		Version: sel.Version(),
		Base:    store.CVSSHash(m), RowBases: store.CVSSRowHashes(m), SevBase: store.SeverityHash(m), Severity: store.SeverityOf(m), Severities: cfg.Severities,
		ViewURL: base + "/cvss", EditURL: base + "/cvss/edit", CalcURL: base + "/cvss/calc",
		SaveURL: base + "/cvss", NoChat: x.noChat(), ReadOnly: s.archived(x), LiveURL: s.liveOf(base+"/cvss", x), Tpl: x.Tpl != "",
		Status: m.Status,
	}
	if x.Tpl == "" {
		v.SeverityURL = base + "/severity"
		if _, v.Override = store.Override(m); v.Override {
			v.SevReason = store.CleanSeverityReason(m.SeverityReason)
		}
	} else {
		v.Severity = cvss.Derive(m.CVSS, m.Severity) // a template takes no override
	}
	if stored, err := cvss.Parse(m.CVSS); err == nil {
		v.HasStored = true
		if stored.Version() != cfg.CVSS.Version {
			v.Switch = cvss.Versions()
		}
	} else if strings.TrimSpace(m.CVSS) != "" {
		v.Foreign = m.CVSS
	}
	stds := cfg.CVSS.StandardOf(sel.Version())
	last := ""
	for _, mt := range sel.Metrics() {
		std := stds[mt.Key]
		system, label := metricLabel(mt.Name)
		cm := cvssMetric{Key: mt.Key, Name: mt.Name, Label: label, Values: mt.Values, Selected: sel[mt.Key], Standard: std,
			SelectedName: sel.ValueName(mt.Key), StandardName: mt.ValueName(std), Reason: reasons[mt.Key]}
		if system != last {
			cm.Head, last = system, system
		}
		cm.NonStandard = cfg.NonStandard(sel, mt.Key)
		written := strings.TrimSpace(cm.Reason) != ""
		if cm.NonStandard || written {
			v.Reasons = append(v.Reasons, cvssReason{Key: mt.Key, Metric: mt.Name, Standard: cm.StandardName, Value: cm.SelectedName, Reason: cm.Reason, NonStandard: cm.NonStandard})
		}
		if cm.NonStandard && !written {
			v.Missing = append(v.Missing, mt.Name)
		}
		cm.Row = cm.NonStandard || cm.Reason != ""
		v.Metrics = append(v.Metrics, cm)
	}
	v.Vector = sel.String()
	if sel.Empty() {
		v.Vector = ""
	}
	if sel.Complete() {
		v.Complete = true
		sc, _ := cvss.Score(sel)
		v.Score, v.Rating = cvss.FormatScore(sc), cvss.Rating(sc)
	}
	return v
}

// cvssPanel is the read view of the stored CVSS state.
func (s *Server) cvssPanel(x subject) cvssView {
	sel, err := cvss.Parse(x.F.Meta.CVSS)
	if err != nil {
		sel = cvss.New(s.conf().CVSS.Version)
	}
	v := s.buildCVSS(x, sel, x.F.Meta.CVSSReasons)
	v.SevWas = v.Severity
	return v
}

// cvssStart is the editor's initial state: stored vector, in its version,
// else team standards.
func (s *Server) cvssStart(x subject) cvssView {
	reasons := x.F.Meta.CVSSReasons
	sel, err := cvss.Parse(x.F.Meta.CVSS)
	if err != nil {
		team := s.conf().CVSS
		sel = cvss.New(team.Version)
		for _, mt := range sel.Metrics() {
			if std, ok := team.Standard[mt.Key]; ok {
				sel[mt.Key] = std
			}
		}
		// a stored reason explains its metric's stored value: one the editor
		// opens at another value is not offered, as cvssFromForm cuts it
		was, _ := cvss.ParsePartial(x.F.Meta.CVSS)
		reasons = map[string]string{}
		for k, r := range x.F.Meta.CVSSReasons {
			if was[k] != "" && was[k] == sel[k] {
				reasons[k] = r
			}
		}
	}
	v := s.buildCVSS(x, sel, reasons)
	over := ""
	if x.Tpl == "" {
		if v.storedSeverity(x.F.Meta); v.Override {
			over = v.Severity
		}
	}
	v.Opened = cvssOpened(sel, reasons, over, v.SevReason)
	return v
}

// keptReason is what a reason's field holds in the editor drawn again: r. A
// stored reason explains the stored value. At another value (moved) the
// editor does not offer it: the field is emptied once (cut), and what it
// holds after that is the user's. Back at the stored value an emptied field
// shows the stored reason again. has: the form sent the field, marked: with
// the mark of one cut before.
func keptReason(stored, posted string, has, marked, moved bool) (r string, cut bool) {
	r = stored
	if has {
		r = posted
	}
	if stored == "" {
		return r, false
	}
	switch {
	case moved && marked && has:
		cut = true
	case moved && (!has || strings.TrimSpace(posted) == stored):
		r, cut = "", true
	case !moved && marked && strings.TrimSpace(r) == "":
		r = stored
	}
	return r, cut
}

// severityFromForm draws the Severity row from the editor's form: the
// severity picked there while the rating is the one it was picked at, else
// m's at the rating now. fromFile: the row holds what m has, read from m and
// not sent by the form.
func (v *cvssView) severityFromForm(m finding.Meta, form url.Values) (fromFile bool) {
	rating, over := store.Override(m)
	posted, at, base := form.Get("severity"), form.Get(ratingField), form.Get(baseField+store.SeverityRow)
	typed, marked := store.CleanSeverityReason(form.Get(sevReasonField)), form.Has(sevCutField)
	stored := ""
	if over {
		stored = store.CleanSeverityReason(m.SeverityReason)
	}
	sev, reason := sevDefault(m, v.Rating)
	picked := posted != "" && v.Rating != "" && at == v.Rating
	if picked {
		sev = posted
	}
	asRead := store.OverrideHash(posted, typed) == base // the override the row was read with
	if !marked && !(picked && asRead) && v.readReason(base, typed, posted, m.Severity) {
		// the words the row was read with, under another severity or rating:
		// a stored reason too, though a colleague wrote another one since.
		// Taken as typed, they would replace that one
		typed, marked = "", true
	}
	moved := sev != m.Severity || v.Rating != rating
	if picked || typed != "" || moved {
		reason, v.SevCut = keptReason(stored, typed, form.Has(sevReasonField), marked, moved)
		// the mark stays after a colleague's clear too: the same words typed
		// again are the user's
		v.SevCut = v.SevCut || marked && stored == ""
	}
	v.setSeverity(sev, reason)
	v.ratingMoved = posted != "" && posted != at && at != v.Rating && !asRead
	return sev == store.SeverityOf(m) && v.Override == over && reason == stored && (!picked || over && typed == "")
}

// readReason reports whether reason is the one of the override base was
// taken of, whose severity is a configured one or one of sevs.
func (v *cvssView) readReason(base, reason string, sevs ...string) bool {
	return slices.ContainsFunc(append(sevs, v.Severities...), func(sev string) bool { return store.OverrideHash(sev, reason) == base })
}

// versionField is the editor's hidden field of the CVSS version it is drawn
// in.
const versionField = "version"

// switchField is the version a button of the editor's switch asks for. Only
// that request sends it, never a Save.
const switchField = "to"

// keptField prefixes the editor's hidden fields of what the switch left in
// the other version (leftFields), so the way back has it again.
const keptField = "kept_"

// keptFields reads them from the form, by the name without the prefix.
func keptFields(form url.Values) map[string]string {
	kept := map[string]string{}
	for k, vs := range form {
		if name, ok := strings.CutPrefix(k, keptField); ok && len(vs) > 0 {
			kept[name] = vs[0]
		}
	}
	return kept
}

// filledField prefixes, among the kept fields, the value the switch itself put
// in the place of a pick that means nothing in the version drawn: it is no
// pick of the user's (carryTo), until they give the metric a value (dropFilled).
const filledField = "filled_"

// dropFilled takes the filledField marks out of kept that count no more: all
// after a vector was pasted, else those whose metric has another value in sel.
// The same value picked again later is then the user's.
func dropFilled(kept map[string]string, sel cvss.Vector, pasted bool) {
	maps.DeleteFunc(kept, func(name, put string) bool {
		key, ok := strings.CutPrefix(name, filledField)
		return ok && (pasted || put != sel[cvss.Twin(key, sel.Version())])
	})
}

// leftFields are the fields of form, whose metrics are at sel, that its
// editor drawn in another version (at out) has no place for: a pick that
// means nothing there, the reason of a metric it does not have, and a severity
// picked by the user, which counts at its rating only.
func leftFields(m finding.Meta, form url.Values, sel, out cvss.Vector) map[string]string {
	left := map[string]string{}
	keep := func(name string) {
		if form.Has(name) {
			left[name] = form.Get(name)
		}
	}
	back := cvss.Carry(out, sel.Version())
	for _, mt := range sel.Metrics() {
		if val := sel[mt.Key]; val != "" && val != back[mt.Key] {
			left[mt.Key] = val
			if put := out[cvss.Twin(mt.Key, out.Version())]; put != "" {
				left[filledField+mt.Key] = put
			}
		}
		if cvss.Twin(mt.Key, out.Version()) == "" {
			keep("reason_" + mt.Key)
			keep(cutField + mt.Key)
		}
	}
	sev, at := form.Get("severity"), form.Get(ratingField)
	read := store.OverrideHash(sev, store.CleanSeverityReason(form.Get(sevReasonField))) == form.Get(baseField+store.SeverityRow)
	if now, _ := sevDefault(m, at); sev != "" && at != "" && sev != now && !read {
		left["severity"], left[ratingField] = sev, at
	}
	return left
}

// leftWork reports whether left holds a pick or words, not only empty boxes
// and marks.
func leftWork(left map[string]string) bool {
	for k, val := range left {
		if !strings.HasPrefix(k, cutField) && strings.TrimSpace(val) != "" {
			return true
		}
	}
	return false
}

// severityBack is form with the severity left in the version drawn now
// (kept), when the metrics give the rating it was picked at and no other
// override was picked at that rating since.
func severityBack(form url.Values, kept map[string]string, rating string) url.Values {
	at := form.Get(ratingField)
	if kept["severity"] == "" || kept[ratingField] != rating || at == rating && form.Get("severity") != at {
		return form
	}
	form = maps.Clone(form)
	form.Set("severity", kept["severity"])
	form.Set(ratingField, rating)
	return form
}

// carryTo is sel in version to: what means the same there (cvss.Carry), then
// for each metric still missing the value left there (kept), else the one of
// the stored vector, when that is of to. The value left there also goes before
// one that only the switch put into sel (filledField).
func carryTo(sel cvss.Vector, to string, kept map[string]string, stored string) cvss.Vector {
	out := cvss.Carry(sel, to)
	for _, mt := range out.Metrics() {
		_, filled := kept[filledField+mt.Key]
		if val := kept[mt.Key]; (out[mt.Key] == "" || filled) && cvss.Valid(to, mt.Key, val) {
			out[mt.Key] = val
		}
	}
	if was, err := cvss.Parse(stored); err == nil && was.Version() == to {
		for _, mt := range was.Metrics() {
			if out[mt.Key] == "" {
				out[mt.Key] = was[mt.Key]
			}
		}
	}
	return out
}

// carriedReasons is form, drawn in version from, with its reasons as an
// editor in version to has them. The words typed for C, I or A go to VC, VI
// or VA, and back, where that box is empty: they explain a value that came
// along. A stored reason stays with its own metric, so its words are not
// moved. The box of a metric that from does not have is as it was left (kept).
func carriedReasons(form url.Values, from, to string, kept, stored map[string]string) url.Values {
	if from == to {
		return form
	}
	out := maps.Clone(form)
	for _, mt := range cvss.MetricsOf(to) {
		if cvss.Twin(mt.Key, from) != "" {
			continue
		}
		for _, name := range []string{"reason_" + mt.Key, cutField + mt.Key} {
			if val, ok := kept[name]; ok {
				out.Set(name, val)
			}
		}
	}
	for _, mt := range cvss.MetricsOf(from) {
		k := mt.Key
		if _, ok := cvss.MetricOf(to, k); ok {
			continue
		}
		words := boxText(form.Get("reason_" + k))
		out.Del("reason_" + k)
		out.Del(cutField + k)
		twin := cvss.Twin(k, to)
		if words == "" || words == boxText(stored[k]) || reasonAsRead(form.Get(baseField+k), words, mt) {
			continue
		}
		if twin != "" && strings.TrimSpace(out.Get("reason_"+twin)) == "" {
			out.Set("reason_"+twin, form.Get("reason_"+k))
		}
	}
	return out
}

// boxText is what a text box holds, or a reason it is filled with, for a
// comparison of the two: a box sends its lines with CRLF.
func boxText(s string) string {
	return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
}

// reasonAsRead reports whether words (boxText) are the reason of mt that base
// was taken of, at any value: the stored one the box was read with, also when
// the file has another one or none since. A file has its lines with either
// end, and a YAML block ends in one.
func reasonAsRead(base, words string, mt cvss.Metric) bool {
	if base == "" {
		return false
	}
	for _, val := range append([]cvss.Value{{}}, mt.Values...) {
		for _, text := range []string{words, words + "\n", strings.ReplaceAll(words, "\n", "\r\n")} {
			if store.RowHash(val.Code+"\x00"+text) == base {
				return true
			}
		}
	}
	return false
}

// fromForm reads radios, an optional pasted vector, reason_<KEY> fields,
// the severity and the All reasons button's state. The editor is drawn in
// the version the switch asks for, else in that of the form or of the paste,
// while the finding may have a vector of it, else in the team's.
func (s *Server) cvssFromForm(x subject, posted url.Values) cvssView {
	cfg, old := s.conf(), x.F.Meta.CVSS
	from := posted.Get(versionField)
	if !slices.Contains(cvss.Versions(), from) {
		from = cvss.V31 // a page or a draft from before the field
	}
	sel := cvss.New(from)
	for _, mt := range sel.Metrics() {
		if val := posted.Get(mt.Key); cvss.Valid(from, mt.Key, val) {
			sel[mt.Key] = val
		}
	}
	picked := sel
	pasteErr := ""
	pasted, pasted30 := false, false
	if p := strings.TrimSpace(posted.Get("paste")); p != "" {
		ver := cvss.Version(p)
		if pasted30 = ver == "3.0"; pasted30 {
			ver = cvss.V31
		}
		if ver != "" && !store.CVSSVersionOK(cfg, ver, old) {
			pasteErr = "CVSS " + cfg.CVSS.Version + " vector expected"
		} else if pv, err := cvss.ParsePartial(p); err != nil {
			pasteErr = "Pasted vector: " + err.Error()
		} else {
			sel, pasted = pv, true
		}
	}
	sent, moved := sel, false
	to := sel.Version()
	left := keptFields(posted)
	dropFilled(left, sel, pasted)
	var back map[string]string // what the switch brings back: a paste does not, Save takes one unseen
	if asked := posted.Get(switchField); asked != "" && store.CVSSVersionOK(cfg, asked, old) {
		if to = asked; to != from {
			back = left
		}
	} else if !store.CVSSVersionOK(cfg, to, old) {
		to, moved = cfg.CVSS.Version, true
	}
	if sel.Version() == from {
		picked = sel
	}
	if to != sel.Version() {
		sel = carryTo(sel, to, back, old)
	}
	stored := x.F.Meta.CVSSReasons
	form := carriedReasons(posted, from, to, back, stored)
	if from != to {
		left = nil
		if store.CVSSVersionOK(cfg, from, old) { // else there is no way back
			left = leftFields(x.F.Meta, posted, picked, sel)
		}
	}
	was, _ := cvss.ParsePartial(old)
	reasons, cut, kept, filled := map[string]string{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, mt := range sel.Metrics() {
		k := mt.Key
		posted, has := form.Get("reason_"+k), form.Has("reason_"+k)
		moved := sel[k] != was[k]
		r, gone := keptReason(stored[k], posted, has, form.Has(cutField+k), moved)
		cut[k] = gone
		if stored[k] != "" {
			// the box of a stored reason at its value stays, also emptied:
			// without it the next redraw would bring the stored words back
			kept[k] = has && !moved
			// the box shows the stored reason as it is now, not text sent
			filled[k] = !moved && r == stored[k] && strings.TrimSpace(posted) == ""
		}
		if has || r != "" {
			reasons[k] = r
		}
	}
	v := s.buildCVSS(x, sel, reasons)
	form = severityBack(form, back, v.Rating)
	v.sent, v.form, v.moved, v.Kept = sent, form, moved, left
	v.AllReasons = form.Get(allReasonsField) != ""
	v.Opened = form.Get(openedField)
	for i := range v.Metrics {
		m := &v.Metrics[i]
		m.Cut = cut[m.Key]
		m.Row = m.Row || kept[m.Key] || v.AllReasons && m.Selected != ""
	}
	sevRead := false // the Severity row was read from the file now
	if x.Tpl == "" {
		sevRead = v.severityFromForm(x.F.Meta, form)
	}
	// against what the editor opens with, not the stored vector: a finding
	// without one opens with the team standards picked
	if start := s.cvssStart(x); v.Vector != start.Vector || !slices.Equal(v.Reasons, start.Reasons) ||
		v.Severity != start.Severity || v.Override && v.SevReason != start.SevReason || leftWork(left) {
		v.Unsaved = true
	}
	if b := form.Get("base"); b != "" {
		v.Base = b
	}
	// the bases the editor was opened with go along each recalculation
	if posted := cvssBases(form); len(posted) > 0 {
		v.RowBases = posted
		// a box the stored reason filled is read now: the base of what it
		// shows, so Save writes that row only when the user changes it
		now := store.CVSSRowHashes(x.F.Meta)
		for k, ok := range filled {
			if ok {
				v.RowBases[k] = now[k]
			}
		}
		// the severity's base stays the one its words were written on, else
		// a Save would put them over a colleague's. A page opened before the
		// row existed sends none: it read no override, so a vector that would
		// drop one made since is a conflict
		if _, ok := posted[store.SeverityRow]; sevRead {
			v.RowBases[store.SeverityRow] = now[store.SeverityRow]
		} else if !ok {
			v.RowBases[store.SeverityRow] = store.SeverityHash(finding.Meta{Severity: x.F.Meta.Severity})
		}
	}
	switch {
	case pasteErr != "":
		v.BadPaste, v.Error = posted.Get("paste"), pasteErr
	case moved:
		v.Error = "CVSS version changed to " + to
	case pasted30:
		// taken as the 3.1 vector of the same metrics (the score is the same)
		v.Error = said30
	}
	return v
}

// said30 is the message line after a CVSS:3.0 vector was pasted: in the
// editor after Apply, and in the panel after a Save that took the paste.
const said30 = "CVSS:3.0 vector, stored as CVSS:3.1"

func (s *Server) cvssGet(w http.ResponseWriter, r *http.Request) {
	if x, ok := s.readSubject(w, r); ok {
		v := s.cvssPanel(x)
		v.Locked = s.lockedFor(r, x)
		s.exec(w, "finding.html", "cvss_panel", v)
	}
}

func (s *Server) cvssEdit(w http.ResponseWriter, r *http.Request) {
	if x, ok := s.editSubject(w, r); ok {
		s.exec(w, "finding.html", "cvss_editor", s.cvssStart(x))
	}
}

func (s *Server) cvssCalc(w http.ResponseWriter, r *http.Request) {
	x, ok := s.editSubject(w, r) // the editor's: refused where the editor is
	if !ok {
		return
	}
	r.ParseForm()
	s.exec(w, "finding.html", "cvss_editor", s.cvssFromForm(x, r.PostForm))
}

// cvssSaveForm is the calculator's Save, read from its form (cvssPart): the
// editor as the form draws it (v), the change to write (ch; nil: nothing),
// and the saved panel's message line (said). A vector with a metric
// unpicked, a paste that cannot be read, a severity without its reason or
// one picked at another rating is refused before any write: incomplete, and
// v says so. So is a form of a version the finding may not have any more: a
// conflict.
// asOpened: the form holds what the editor opened with (cvssAsOpened), so
// Save all writes nothing for it; its own Save writes what it shows.
// ownSeverity: the Severity row is the user's, which a conflict keeps
// (cvssRefused).
type cvssSaveForm struct {
	v           cvssView
	ch          *store.CVSSChange
	said        string
	incomplete  bool
	conflict    bool
	asOpened    bool
	ownSeverity bool
}

// cvssPart reads the calculator's Save from its form (x's).
func (s *Server) cvssPart(x subject, form url.Values) cvssSaveForm {
	v := s.cvssFromForm(x, form)
	vector := ""
	reasons := map[string]string{}
	said := "" // the saved panel's message line
	asOpened := false
	clearing := form.Get("action") == "clear"
	if !clearing {
		asOpened = cvssAsOpened(v, form)
		if v.BadPaste != "" {
			// Save takes the paste field without Apply: one it cannot
			// read is not left for the metrics' vector
			return cvssSaveForm{v: v, incomplete: true}
		}
		if v.moved {
			// the metrics as drawn now are not what the user picked
			return cvssSaveForm{v: v, incomplete: true, conflict: true, asOpened: asOpened}
		}
		if v.Error == said30 { // Save takes the paste field without Apply
			said = said30
		}
		if !v.Complete {
			v.Error = fmt.Sprintf("All %d base metrics required", len(v.Metrics))
			return cvssSaveForm{v: v, incomplete: true, asOpened: asOpened}
		}
		if v.ratingMoved {
			// the paste gives another rating than the one the severity was
			// picked at: the pick is not dropped unseen. Not as it opened,
			// also when the paste is the stored vector
			v.Error, v.SevRefused, v.Unsaved = "CVSS rating changed to "+v.Rating, true, true
			return cvssSaveForm{v: v, incomplete: true}
		}
		if v.Override && v.SevReason == "" {
			v.Error, v.SevRefused = "Severity reason required", true
			return cvssSaveForm{v: v, incomplete: true, asOpened: asOpened}
		}
		vector = v.Vector
		for _, m := range v.Metrics {
			// the reason of each metric whose box was sent, as the editor
			// shows it: a stored one is not sent along for another value
			// (cvssFromForm), and an empty box stores nothing
			if v.form.Has("reason_" + m.Key) {
				reasons[m.Key] = m.Reason
			}
		}
	}
	if bases := cvssBases(form); len(bases) > 0 {
		// per row: only the rows the user changed are written, each checked
		// against the base it was read with
		ch := store.CVSSChange{Reasons: map[string]string{}, Bases: map[string]string{}}
		if b, ok := bases[store.CVSSRow]; !ok || store.RowHash(vector) != b {
			ch.Vector, ch.Bases[store.CVSSRow] = &vector, b
		}
		sel, _ := cvss.ParsePartial(vector)
		for k, val := range reasons {
			// the user's change: the reason, or the value it explains
			if b, ok := bases[k]; !ok || store.ReasonHash(sel[k], val) != b {
				ch.Reasons[k], ch.Bases[k] = val, b
			}
		}
		if clearing && ch.Vector == nil && len(x.F.Meta.CVSSReasons) > 0 {
			// reasons without a vector (a file written by hand): the clear takes them
			ch.Vector, ch.Bases[store.CVSSRow] = &vector, bases[store.CVSSRow]
		}
		sevBase, own := v.RowBases[store.SeverityRow], false
		if x.Tpl == "" {
			sev, why := s.severityChange(x.F.Meta, v, sevBase, ch.Vector != nil && !clearing)
			// the rating beside a changed vector may just follow it: that is
			// no pick to end an override the user has not seen
			own = sev != nil && (v.Override || store.RowHash(v.Vector) == bases[store.CVSSRow] || sevBase == store.SeverityHash(x.F.Meta))
			if !clearing { // a clear keeps the severity there is
				ch.Severity, ch.SeverityReason = sev, why
			}
		}
		switch {
		case ch.Vector == nil && len(ch.Reasons) == 0 && ch.Severity == nil:
			return cvssSaveForm{v: v, said: said, asOpened: asOpened}
		case ch.Vector == nil && !v.HasStored:
			ch.Vector, ch.Bases[store.CVSSRow] = &vector, bases[store.CVSSRow]
		}
		if x.Tpl == "" && (ch.Severity != nil || ch.Vector != nil) {
			// a vector may drop an override: only the one that was read
			ch.Bases[store.SeverityRow] = sevBase
		}
		if ch.Vector != nil && !clearing {
			// so does it with a reason of a value it changes, also of a metric
			// the version drawn does not have
			for k, b := range bases {
				if _, ok := ch.Bases[k]; !ok && k != store.SeverityRow {
					ch.Bases[k] = b
				}
			}
		}
		return cvssSaveForm{v: v, ch: &ch, said: said, asOpened: asOpened, ownSeverity: own}
	}
	// the whole state against its one base (UpdateCVSSRows)
	ch := store.CVSSChange{Vector: &vector, Reasons: reasons, Table: form.Get("base")}
	own := x.Tpl == "" && v.Override && form.Has("severity")
	if own && !clearing {
		ch.Severity, ch.SeverityReason = &v.Severity, v.SevReason
	}
	return cvssSaveForm{v: v, ch: &ch, said: said, asOpened: asOpened, ownSeverity: own}
}

// severityChange is what a Save of the editor v writes of the severity: nil
// when the row shows what it was read as (base), so a colleague's change of
// it stays. An override is also sent along a vector (vector) that changes
// m's rating, which would drop it; the rating is sent to end an override.
func (s *Server) severityChange(m finding.Meta, v cvssView, base string, vector bool) (sev *string, reason string) {
	if v.Override {
		rating, _ := store.Override(m)
		if store.OverrideHash(v.Severity, v.SevReason) != base || vector && v.Rating != rating {
			return &v.Severity, v.SevReason
		}
		return nil, ""
	}
	if store.Kept(m) && base == store.SeverityHash(m) {
		// the severity there is from before the vector was read, and the row
		// shows the rating: that ends it
		return &v.Rating, ""
	}
	// base is an override's when it is of none of the severities alone
	alone := append([]string{"", m.Severity}, s.conf().Severities...)
	if base == "" || slices.ContainsFunc(alone, func(sev string) bool {
		return store.SeverityHash(finding.Meta{Severity: sev}) == base
	}) {
		return nil, ""
	}
	return &v.Rating, ""
}

// cvssRefused is the calculator after its Save (c) was refused (err), with
// the answer's status: a conflict is saved against the rows now (x's). A
// severity that is not the user's is then drawn as it is now, so the next
// Save does not take a colleague's override away unseen.
func cvssRefused(x subject, c cvssSaveForm, err error) (cvssView, int) {
	v := c.v
	if errors.Is(err, store.ErrConflict) {
		if x.Tpl == "" && !c.ownSeverity {
			typed := "" // words kept in the hidden field while the rating is shown
			if !v.Override {
				typed = v.SevReason
			}
			if v.storedSeverity(x.F.Meta); !v.Override {
				v.SevReason = typed
			}
		}
		v.Error = x.changedText()
		v.Base, v.RowBases = store.CVSSHash(x.F.Meta), store.CVSSRowHashes(x.F.Meta)
		return v, http.StatusConflict
	}
	v.Error = err.Error()
	return v, http.StatusBadRequest
}

func (s *Server) cvssSave(w http.ResponseWriter, r *http.Request) {
	x, ok := s.editSubject(w, r)
	if !ok {
		return
	}
	r.ParseForm()
	c := s.cvssPart(x, r.PostForm)
	if c.incomplete {
		status := http.StatusBadRequest
		if c.conflict {
			status = http.StatusConflict
		}
		s.execStatus(w, status, "finding.html", "cvss_editor", c.v)
		return
	}
	var err error
	if c.ch != nil {
		err = s.saveCVSS(x, *c.ch, saver(r))
	}
	switch {
	case errors.Is(err, store.ErrConflict), errors.Is(err, store.ErrInvalidValue):
		v, status := cvssRefused(x, c, err)
		s.execStatus(w, status, "finding.html", "cvss_editor", v)
		return
	case err != nil:
		s.fail(w, err)
		return
	}
	s.panelSaying(w, x, c.said)
}

// conflictText is the conflict state of an editor: it never blames anyone
// (the change may be the user's own, in another tab or by MCP).
const conflictText = "The finding changed since you read it"

// cvssBases reads the editor's per-row bases (base:cvss, base:<METRIC>).
func cvssBases(form url.Values) map[string]string {
	out := map[string]string{}
	for k, vs := range form {
		if name, ok := strings.CutPrefix(k, baseField); ok && len(vs) > 0 {
			out[name] = vs[0]
		}
	}
	return out
}

// panelSaying is the read panel after a write, with said ("" for none) on
// its message line. It sends along what shows the severity elsewhere on
// the page (OOB): a finding's sevpill, a template's Template panel fields.
func (s *Server) panelSaying(w http.ResponseWriter, x subject, said string) {
	x, err := s.reread(x)
	if err != nil {
		s.fail(w, err)
		return
	}
	v := s.cvssPanel(x)
	v.OOB = true
	v.Error = said
	s.execSaved(w, x, "cvss_panel", v)
}

func (s *Server) severitySave(w http.ResponseWriter, r *http.Request) {
	ref, ok := s.editRef(w, r)
	if !ok {
		return
	}
	err := s.Store.UpdateSeverity(ref.EngID, ref.Dir, r.FormValue("severity"), r.FormValue("base"), auth.UserFrom(r.Context()))
	if errors.Is(err, store.ErrConflict) {
		// Show the current (other person's) severity so the user can decide again.
		v := s.cvssPanel(ofFinding(ref))
		v.OOB = true
		v.Error = conflictText
		s.execStatus(w, http.StatusConflict, "finding.html", "cvss_panel", v)
		return
	}
	if errors.Is(err, store.ErrInvalidValue) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	s.panelSaying(w, ofFinding(ref), "")
}
