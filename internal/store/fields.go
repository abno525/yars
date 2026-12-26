package store

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
)

func sortedPairs(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "\x00" + m[k] + "\x00")
	}
	return b.String()
}

// CVSSHash identifies the CVSS state (vector + reasons, and an override with
// its reason) for optimistic concurrency.
func CVSSHash(m finding.Meta) string {
	state := m.CVSS + "\x00" + sortedPairs(m.CVSSReasons)
	if _, over := Override(m); over {
		state += "\x00" + m.Severity + "\x00" + CleanSeverityReason(m.SeverityReason)
	}
	return BodyHash(state)
}

// DetailsHash identifies the details table state for optimistic concurrency.
func DetailsHash(m finding.Meta) string { return BodyHash(sortedPairs(m.Details)) }

// UpdateCVSS sets the CVSS vector (canonicalised) and merges reasons (empty
// value deletes, absent keys are kept while their metric keeps its value:
// reasonsAfter). The severity follows the vector unless an override stays
// (severityAfter). An empty vector clears CVSS with its reasons and keeps the
// last severity as a manual value.
func (s *Store) UpdateCVSS(engID, dir, vector string, reasons map[string]string, base string, a Actor) error {
	_, err := s.UpdateCVSSRows(engID, dir, CVSSChange{Vector: &vector, Reasons: reasons, Table: base}, a)
	return err
}

// CVSSRow is the key of the vector among CVSSChange.Bases (the reasons are
// keyed by metric).
const CVSSRow = "cvss"

// SeverityRow is the severity's key among CVSSChange.Bases and
// CVSSRowHashes.
const SeverityRow = "severity"

// CVSSChange is an edit of the CVSS rows: the vector (nil keeps it, read
// inside the change), reasons by metric (empty deletes) and the severity.
// Each row with a base in Bases (as CVSSRowHashes gives it) is refused only
// if that row changed since, and so is a vector that takes away a reason with
// a base there (droppedReasons); Table, the whole state's base (CVSSHash),
// passes them all while nothing changed.
type CVSSChange struct {
	Vector         *string
	Reasons        map[string]string
	Severity       *string // nil: it follows the vector; the vector's rating: no override
	SeverityReason string  // with a Severity other than the rating
	Bases          map[string]string
	Table          string
}

// CVSSRowHashes are the bases of the vector (CVSSRow), of each reason and of
// the severity (SeverityRow). A reason's base covers its metric's value too:
// the reason explains that value, so an edit of it is refused once the
// metric changed. The metrics are those of the vector's version, of 3.1
// without a vector.
func CVSSRowHashes(m finding.Meta) map[string]string {
	out := map[string]string{CVSSRow: RowHash(m.CVSS), SeverityRow: SeverityHash(m)}
	v, _ := cvss.ParsePartial(m.CVSS)
	for _, mt := range v.Metrics() {
		out[mt.Key] = RowHash(reasonRow(m, mt.Key))
	}
	return out
}

// reasonRow is what a reason's base is of: its metric's value and the
// reason.
func reasonRow(m finding.Meta, key string) string {
	val := ""
	if v, err := cvss.ParsePartial(m.CVSS); err == nil {
		val = v[key]
	}
	return val + "\x00" + m.CVSSReasons[key]
}

// ReasonHash is the base of a reason with its metric at value (as
// CVSSRowHashes gives it).
func ReasonHash(value, reason string) string {
	return RowHash(value + "\x00" + strings.TrimSpace(reason))
}

// UpdateCVSSRows applies ch (see UpdateCVSS) and returns the new bases of
// every CVSS row.
func (s *Store) UpdateCVSSRows(engID, dir string, ch CVSSChange, a Actor) (map[string]string, error) {
	v, err := s.changeVector(ch)
	if err != nil {
		return nil, err
	}
	var out map[string]string
	err = s.mutateContent(engID, dir, a, func(f *finding.Finding) (string, error) {
		msg, bases, err := applyCVSS(s.Config(), f, ch, v)
		out = bases
		return msg, err
	})
	return out, err
}

// changeVector is the vector ch writes, nil when it writes none or clears
// it; an invalid one is refused, and so is a severity that is none of the
// configured ones. Whether its version may be written depends on the vector
// there is: applyCVSS asks.
func (s *Store) changeVector(ch CVSSChange) (cvss.Vector, error) {
	if ch.Severity != nil {
		if *ch.Severity == "" {
			return nil, fmt.Errorf("%w: choose a severity", ErrInvalidValue)
		}
		if err := knownSeverity(s.Config(), *ch.Severity); err != nil {
			return nil, err
		}
	}
	if ch.Vector == nil || strings.TrimSpace(*ch.Vector) == "" {
		return nil, nil
	}
	v, err := cvss.Parse(*ch.Vector)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidValue, err)
	}
	return v, nil
}

// applyCVSS writes ch into f, a finding or a template: v is ch's vector
// (changeVector). It is refused with ErrConflict when a row ch writes changed
// since it was read, then when the vector is of a version it may not have
// (CheckCVSS). It returns the commit message and the new bases of every CVSS
// row.
func applyCVSS(cfg config.Config, f *finding.Finding, ch CVSSChange, v cvss.Vector) (string, map[string]string, error) {
	m := f.Meta
	reasons := ch.Reasons
	if ch.Table == "" || CVSSHash(m) != ch.Table {
		// exactly the rows written, each against its own base; once
		// any base is given, a written row without one is refused
		checked := ch.Table != "" || len(ch.Bases) > 0
		stale := func(k, now string) bool {
			b, ok := ch.Bases[k]
			if !ok {
				return checked
			}
			return b != "" && now != b
		}
		if ch.Vector != nil && stale(CVSSRow, RowHash(m.CVSS)) {
			return "", nil, ErrConflict
		}
		for k := range reasons {
			if stale(k, RowHash(reasonRow(m, k))) {
				return "", nil, ErrConflict
			}
		}
		if v != nil {
			for _, k := range droppedReasons(m, v, reasons) {
				// the vector takes the reason away: checked when it was read
				if ch.Bases[k] != "" && stale(k, RowHash(reasonRow(m, k))) {
					return "", nil, ErrConflict
				}
			}
		}
		writes := ch.Severity != nil
		if was, over := Override(m); !writes && over && v != nil && ratingOf(v) != was {
			// the vector drops the override: checked when the severity was
			// read (a change without its base takes none into account)
			writes = ch.Bases[SeverityRow] != ""
		}
		if writes && stale(SeverityRow, SeverityHash(m)) {
			return "", nil, ErrConflict
		}
	}
	if ch.Vector == nil {
		// the vector as it is now (a reason edit never writes back an
		// older one)
		var err error
		if v, err = cvss.Parse(m.CVSS); err != nil {
			return "", nil, fmt.Errorf("%w: set a CVSS vector first", ErrInvalidValue)
		}
	} else if v != nil {
		// stored canonical
		if _, err := CheckCVSS(cfg, v.String(), m.CVSS); err != nil {
			return "", nil, err
		}
	}
	if v != nil {
		for _, k := range slices.Sorted(maps.Keys(reasons)) {
			if _, ok := cvss.MetricOf(v.Version(), k); !ok && strings.TrimSpace(reasons[k]) != "" {
				return "", nil, fmt.Errorf("%w: %s is not a CVSS %s base metric", ErrInvalidValue, k, v.Version())
			}
		}
	}
	nm := m
	nm.CVSS, nm.CVSSReasons = "", reasonsAfter(m, v, reasons)
	if v != nil {
		nm.CVSS = v.String()
	}
	var err error
	if nm.Severity, nm.SeverityReason, err = severityAfter(m, v, ch); err != nil {
		return "", nil, err
	}
	msg, err := writeCVSS(f, m, nm, v, ch.Severity != nil)
	if err != nil {
		return "", nil, err
	}
	return msg, CVSSRowHashes(nm), nil
}

// reasonsAfter is the reasons of m once vector v (nil clears it) and
// reasons are written. A reason explains one value of its metric: when v
// changes that value and reasons brings no text for the metric, the stored
// reason goes, and a cleared vector keeps none.
func reasonsAfter(m finding.Meta, v cvss.Vector, reasons map[string]string) map[string]string {
	if v == nil {
		return map[string]string{}
	}
	merged := mergeReasons(m.CVSSReasons, reasons)
	for _, k := range droppedReasons(m, v, reasons) {
		delete(merged, k)
	}
	return merged
}

// droppedReasons are the metrics whose stored reason in m goes with vector v:
// it changes their value, and reasons brings no text for them.
func droppedReasons(m finding.Meta, v cvss.Vector, reasons map[string]string) []string {
	was, err := cvss.ParsePartial(m.CVSS)
	if err != nil {
		was = cvss.New(v.Version())
	}
	var out []string
	for k := range m.CVSSReasons {
		if was[k] != v[k] && strings.TrimSpace(reasons[k]) == "" {
			out = append(out, k)
		}
	}
	return out
}

// mergeReasons is old with reasons applied (an empty one deletes).
func mergeReasons(old, reasons map[string]string) map[string]string {
	merged := map[string]string{}
	for k, r := range old {
		merged[k] = r
	}
	for k, r := range reasons {
		if r = strings.TrimSpace(r); r == "" {
			delete(merged, k)
		} else {
			merged[k] = r
		}
	}
	return merged
}

// writeCVSS sets vector v (nil clears it) in f, whose meta was m, with the
// reasons and the severity that go with it (nm, the meta after). picked: the
// change names the severity, so an override is named in the message.
func writeCVSS(f *finding.Finding, m, nm finding.Meta, v cvss.Vector, picked bool) (string, error) {
	{
		// a reason whose text stays is left as the file writes it
		if nm.SeverityReason == "" {
			if err := f.SetMeta("severity_reason", nil); err != nil {
				return "", err
			}
		} else if nm.SeverityReason != CleanSeverityReason(m.SeverityReason) {
			if err := f.SetMeta("severity_reason", nm.SeverityReason); err != nil {
				return "", err
			}
		}
		if v == nil {
			// the reasons explain values that are gone
			if len(m.CVSSReasons) > 0 {
				if err := f.SetMeta("cvss_reasons", nil); err != nil {
					return "", err
				}
			}
			if m.CVSS == "" {
				return "clear CVSS", nil
			}
			if err := f.SetMeta("severity", nm.Severity); err != nil {
				return "", err
			}
			return "clear CVSS", f.SetMeta("cvss", nil)
		}
		score, _ := cvss.Score(v)
		merged := nm.CVSSReasons
		if err := f.SetMeta("severity", nm.Severity); err != nil {
			return "", err
		}
		// a vector that stays is left as the file writes it
		if m.CVSS != v.String() {
			if err := f.SetMeta("cvss", v.String()); err != nil {
				return "", err
			}
		}
		var rv any
		if len(merged) > 0 {
			keys := make([]string, 0, len(v.Metrics()))
			for _, mt := range v.Metrics() {
				keys = append(keys, mt.Key)
			}
			rv = finding.OrderedMap(keys, merged)
		}
		if err := f.SetMeta("cvss_reasons", rv); err != nil {
			return "", err
		}
		_, over := Override(nm)
		if m.CVSS == v.String() {
			// the vector stays: name the reasons that changed, and the severity
			var changed, parts []string
			for _, mt := range v.Metrics() {
				if merged[mt.Key] != m.CVSSReasons[mt.Key] {
					changed = append(changed, mt.Key)
				}
			}
			switch len(changed) {
			case 0:
			case 1:
				parts = append(parts, "edit CVSS reason "+changed[0])
			default:
				parts = append(parts, "edit CVSS reasons "+strings.Join(changed, ", "))
			}
			switch _, was := Override(m); {
			case over && (!was || nm.Severity != m.Severity):
				parts = append(parts, "override severity "+nm.Severity)
			case over && nm.SeverityReason != CleanSeverityReason(m.SeverityReason):
				parts = append(parts, "edit severity reason")
			case was && !over:
				parts = append(parts, "clear severity override")
			}
			if len(parts) > 0 {
				return strings.Join(parts, ", "), nil
			}
		}
		msg := "set CVSS " + cvss.FormatScore(score)
		if picked && over {
			msg += ", override severity " + nm.Severity
		}
		return msg, nil
	}
}

// UpdateSeverity sets a manual severity; refused when a valid vector exists.
// A non-empty base must match SeverityHash of the current meta.
func (s *Store) UpdateSeverity(engID, dir, sev, base string, a Actor) error {
	if sev == "" {
		return fmt.Errorf("%w: choose a severity", ErrInvalidValue)
	}
	if err := knownSeverity(s.Config(), sev); err != nil {
		return err
	}
	return s.mutateContent(engID, dir, a, func(f *finding.Finding) (string, error) {
		if base != "" && SeverityHash(f.Meta) != base {
			return "", ErrConflict
		}
		if _, err := cvss.Parse(f.Meta.CVSS); err == nil {
			return "", fmt.Errorf("%w: severity is derived from the CVSS vector", ErrInvalidValue)
		}
		return plainSeverity(f, sev)
	})
}

// plainSeverity sets the severity of f, which has no vector to rate it.
func plainSeverity(f *finding.Finding, sev string) (string, error) {
	// a reason left in the file: it explained a rating that is gone
	if err := f.SetMeta("severity_reason", nil); err != nil {
		return "", err
	}
	return "set severity " + sev, f.SetMeta("severity", sev)
}

// RowHash identifies one value (a details row, the CVSS vector, one CVSS
// reason) for optimistic concurrency per row.
func RowHash(value string) string { return BodyHash("\x00row\x00" + value) }

// DetailsRowHashes are the bases of each details row (RowHash).
func DetailsRowHashes(m finding.Meta) map[string]string {
	out := map[string]string{}
	for k, v := range m.Details {
		out[k] = RowHash(v)
	}
	return out
}

// UpdateDetails replaces the given details rows (other existing rows kept).
// A non-empty base is the whole table's (DetailsHash), or for a single row
// that row's own (RowHash).
func (s *Store) UpdateDetails(engID, dir string, values map[string]string, base string, a Actor) error {
	_, err := s.UpdateDetailsBase(engID, dir, values, base, a)
	return err
}

// UpdateDetailsBase is UpdateDetails returning the new base (RowHash) of
// each written row.
func (s *Store) UpdateDetailsBase(engID, dir string, values map[string]string, base string, a Actor) (map[string]string, error) {
	return s.updateDetails(engID, dir, values, nil, base, a)
}

// UpdateDetailsRows replaces the given details rows, each checked on its
// own: a row with a base (RowHash of the value it was read with) is refused
// with ErrConflict only when that row changed since; with no bases at all
// nothing is checked, but once bases are given a written row without one
// is refused. Other rows are kept. It returns each written row's new base.
func (s *Store) UpdateDetailsRows(engID, dir string, values, bases map[string]string, a Actor) (map[string]string, error) {
	return s.updateDetails(engID, dir, values, bases, "", a)
}

func (s *Store) updateDetails(engID, dir string, values, bases map[string]string, table string, a Actor) (map[string]string, error) {
	e := DetailsEdit{Values: values, Bases: bases, Table: table}
	var out map[string]string
	err := s.mutateContent(engID, dir, a, func(f *finding.Finding) (string, error) {
		msg, err := e.apply(s, f)
		if err != nil {
			return "", err
		}
		out = map[string]string{}
		for k := range values {
			out[k] = RowHash(f.Meta.Details[k])
		}
		return msg, nil
	})
	return out, err
}

// detailsStale refuses with ErrConflict a write of values over the details
// of m (a finding's or a template's) that changed since they were read:
// table is the whole table's base (DetailsHash, or for a single row that
// row's RowHash; UpdateDetailsBase); without it each row is checked on its
// own against bases (UpdateDetailsRows).
func detailsStale(m finding.Meta, values, bases map[string]string, table string) error {
	if table != "" {
		ok := DetailsHash(m) == table
		if len(values) == 1 {
			for k := range values {
				ok = ok || RowHash(m.Details[k]) == table
			}
		}
		if !ok {
			return ErrConflict
		}
		return nil
	}
	for k := range values {
		b, ok := bases[k]
		// once any base is given, a written row without one is refused
		if (!ok && len(bases) > 0) || (b != "" && RowHash(m.Details[k]) != b) {
			return ErrConflict
		}
	}
	return nil
}

// CleanRow is a details value as stored: no trailing blanks on a line, no
// blank lines around it.
func CleanRow(v string) string {
	lines := strings.Split(strings.ReplaceAll(v, "\r\n", "\n"), "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " \t")
	}
	return strings.Trim(strings.Join(lines, "\n"), "\n")
}

func (s *Store) writeDetails(f *finding.Finding, values map[string]string) (string, error) {
	merged := map[string]string{}
	for k, v := range f.Meta.Details {
		merged[k] = v
	}
	for k, v := range values {
		merged[k] = CleanRow(v)
	}
	if err := f.SetMeta("details", finding.OrderedMap(s.Config().DetailsRows, merged)); err != nil {
		return "", err
	}
	f.Meta.Details = merged
	return "edit details", nil
}
