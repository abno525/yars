// Package cvss parses and scores CVSS base vectors (FIRST specification) of
// 3.1 and 4.0.
package cvss

import (
	"fmt"
	"math"
	"slices"
	"strings"
)

// The versions a vector can be of.
const (
	V31 = "3.1"
	V40 = "4.0"
)

// Versions are the versions this build reads, scores and can be set to.
func Versions() []string { return []string{V31, V40} }

// Vector maps a base metric key (e.g. "AV") to its value code (e.g. "N"). It
// holds its version too (versionKey), so nobody ranges over one: Metrics
// lists what it can have.
type Vector map[string]string

// versionKey is where a Vector has its version. No metric has this key.
const versionKey = "CVSS"

// New is a vector of version with no metric picked.
func New(version string) Vector { return Vector{versionKey: version} }

// Version is the version v is written in. One made without New is a 3.1
// vector.
func (v Vector) Version() string {
	if ver := v[versionKey]; ver != "" {
		return ver
	}
	return V31
}

// Metrics are the base metrics of v's version.
func (v Vector) Metrics() []Metric { return MetricsOf(v.Version()) }

// ValueName is the name of v's value for metric key, "" when none is picked.
func (v Vector) ValueName(key string) string {
	m, _ := MetricOf(v.Version(), key)
	return m.ValueName(v[key])
}

// Empty reports whether no metric is picked.
func (v Vector) Empty() bool {
	n := len(v)
	if _, ok := v[versionKey]; ok {
		n--
	}
	return n == 0
}

type Value struct{ Code, Name string }

type Metric struct {
	Key, Name string
	Values    []Value
}

var cia = []Value{{"N", "None"}, {"L", "Low"}, {"H", "High"}}

var metrics31 = []Metric{
	{"AV", "Attack Vector", []Value{{"N", "Network"}, {"A", "Adjacent"}, {"L", "Local"}, {"P", "Physical"}}},
	{"AC", "Attack Complexity", []Value{{"L", "Low"}, {"H", "High"}}},
	{"PR", "Privileges Required", []Value{{"N", "None"}, {"L", "Low"}, {"H", "High"}}},
	{"UI", "User Interaction", []Value{{"N", "None"}, {"R", "Required"}}},
	{"S", "Scope", []Value{{"U", "Unchanged"}, {"C", "Changed"}}},
	{"C", "Confidentiality", cia},
	{"I", "Integrity", cia},
	{"A", "Availability", cia},
}

// MetricsOf lists the base metrics of version in canonical order, nil for a
// version that is none of Versions.
func MetricsOf(version string) []Metric {
	switch version {
	case V31:
		return metrics31
	case V40:
		return metrics40
	}
	return nil
}

// MetricOf is the base metric key of version.
func MetricOf(version, key string) (Metric, bool) {
	for _, m := range MetricsOf(version) {
		if m.Key == key {
			return m, true
		}
	}
	return Metric{}, false
}

// ValueName is the name of the metric's value code, and code itself when it
// has none.
func (m Metric) ValueName(code string) string {
	for _, v := range m.Values {
		if v.Code == code {
			return v.Name
		}
	}
	return code
}

// Valid reports whether code is a value of metric key in version.
func Valid(version, key, code string) bool {
	m, _ := MetricOf(version, key)
	return slices.ContainsFunc(m.Values, func(v Value) bool { return v.Code == code })
}

// Parse parses a complete base vector of one of Versions, or of 3.0 (any
// metric order, any case).
func Parse(s string) (Vector, error) {
	v, err := ParsePartial(s)
	if err != nil {
		return nil, err
	}
	for _, m := range v.Metrics() {
		if _, ok := v[m.Key]; !ok {
			return nil, fmt.Errorf("missing metric %s (%s): add %s", m.Key, m.Name, m.codes(m.Key+":"))
		}
	}
	return v, nil
}

// codes lists a metric's values for a message, each after prefix: "N, L
// or H", "A:N, A:L or A:H". Every metric has at least two.
func (m Metric) codes(prefix string) string {
	cs := make([]string, len(m.Values))
	for i, v := range m.Values {
		cs[i] = prefix + v.Code
	}
	return strings.Join(cs[:len(cs)-1], ", ") + " or " + cs[len(cs)-1]
}

// Version is the CVSS version a vector is written in, by its prefix: "3.0",
// one of Versions, or "" for anything Parse does not read. A 3.0 vector is
// read as the 3.1 vector of the same metrics (the base score is the same) and
// written back as 3.1 (String): whoever takes one in says so.
func Version(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	for _, v := range append(Versions(), "3.0") {
		if strings.HasPrefix(s, "CVSS:"+v+"/") {
			return v
		}
	}
	return ""
}

// ParsePartial is Parse but allows missing metrics.
func ParsePartial(s string) (Vector, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	ver := Version(s)
	if ver == "" {
		return nil, fmt.Errorf("not a CVSS 3.x or 4.0 vector: missing CVSS:3.1/ or CVSS:4.0/ prefix")
	}
	rest := s[len("CVSS:"+ver+"/"):]
	if ver == "3.0" {
		ver = V31
	}
	v := New(ver)
	for _, part := range strings.Split(rest, "/") {
		if part == "" {
			continue
		}
		k, val, ok := strings.Cut(part, ":")
		if !ok {
			return nil, fmt.Errorf("invalid component %s: write metric:value, for example AC:L", part)
		}
		m, known := MetricOf(ver, k)
		if !known {
			return nil, fmt.Errorf("unknown metric %s (only base metrics are supported)", k)
		}
		if _, dup := v[k]; dup {
			return nil, fmt.Errorf("duplicate metric %s", k)
		}
		if !Valid(ver, k, val) {
			if val == "" {
				return nil, fmt.Errorf("no value for %s (%s): use %s", k, m.Name, m.codes(""))
			}
			return nil, fmt.Errorf("invalid value %s for %s (%s): use %s", val, k, m.Name, m.codes(""))
		}
		v[k] = val
	}
	return v, nil
}

// Complete reports whether v has every metric of its version. A vector of a
// version that is none of Versions has no metrics, and is never complete.
func (v Vector) Complete() bool {
	ms := v.Metrics()
	for _, m := range ms {
		if _, ok := v[m.Key]; !ok {
			return false
		}
	}
	return len(ms) > 0
}

// String returns the canonical form of v's version with the metrics present.
func (v Vector) String() string {
	var b strings.Builder
	b.WriteString("CVSS:" + v.Version())
	for _, m := range v.Metrics() {
		if val, ok := v[m.Key]; ok {
			b.WriteString("/" + m.Key + ":" + val)
		}
	}
	return b.String()
}

var weights = map[string]map[string]float64{
	"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
	"AC": {"L": 0.77, "H": 0.44},
	"UI": {"N": 0.85, "R": 0.62},
	"C":  {"H": 0.56, "L": 0.22, "N": 0},
	"I":  {"H": 0.56, "L": 0.22, "N": 0},
	"A":  {"H": 0.56, "L": 0.22, "N": 0},
}

func roundup(x float64) float64 {
	i := int(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000
	}
	return (math.Floor(float64(i)/10000) + 1) / 10
}

// Score computes the base score of v in its version.
func Score(v Vector) (float64, error) {
	if !v.Complete() {
		return 0, fmt.Errorf("incomplete vector")
	}
	if v.Version() == V40 {
		return score40(v), nil
	}
	changed := v["S"] == "C"
	pr := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}[v["PR"]]
	if changed {
		pr = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}[v["PR"]]
	}
	iss := 1 - (1-weights["C"][v["C"]])*(1-weights["I"][v["I"]])*(1-weights["A"][v["A"]])
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	expl := 8.22 * weights["AV"][v["AV"]] * weights["AC"][v["AC"]] * pr * weights["UI"][v["UI"]]
	if impact <= 0 {
		return 0, nil
	}
	if changed {
		return roundup(math.Min(1.08*(impact+expl), 10)), nil
	}
	return roundup(math.Min(impact+expl, 10)), nil
}

// Rating maps a score to a severity name.
func Rating(score float64) string {
	switch {
	case score == 0:
		return "info"
	case score < 4.0:
		return "low"
	case score < 7.0:
		return "medium"
	case score < 9.0:
		return "high"
	}
	return "critical"
}

func FormatScore(f float64) string { return fmt.Sprintf("%.1f", f) }

// Text is the base score and the vector as they are shown, both "" when vector
// is not a complete valid base vector.
func Text(vector string) (score, shown string) {
	v, err := Parse(vector)
	if err != nil {
		return "", ""
	}
	s, _ := Score(v)
	return FormatScore(s), v.String()
}

// Derive returns the rating of vector when it is a complete valid base
// vector, otherwise the stored severity.
func Derive(vector, stored string) string {
	v, err := Parse(vector)
	if err != nil {
		return stored
	}
	s, _ := Score(v)
	return Rating(s)
}
