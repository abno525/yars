package cvss

import "math"

// score40 is the CVSS 4.0 base score of a complete vector; nil while this
// build has no table for it, and 4.0 is then a version it does not know
// (Versions).
var score40 func(Vector) float64

var metrics40 = []Metric{
	{"AV", "Attack Vector", []Value{{"N", "Network"}, {"A", "Adjacent"}, {"L", "Local"}, {"P", "Physical"}}},
	{"AC", "Attack Complexity", []Value{{"L", "Low"}, {"H", "High"}}},
	{"AT", "Attack Requirements", []Value{{"N", "None"}, {"P", "Present"}}},
	{"PR", "Privileges Required", []Value{{"N", "None"}, {"L", "Low"}, {"H", "High"}}},
	{"UI", "User Interaction", []Value{{"N", "None"}, {"P", "Passive"}, {"A", "Active"}}},
	{"VC", "Vulnerable System Confidentiality", cia},
	{"VI", "Vulnerable System Integrity", cia},
	{"VA", "Vulnerable System Availability", cia},
	{"SC", "Subsequent System Confidentiality", cia},
	{"SI", "Subsequent System Integrity", cia},
	{"SA", "Subsequent System Availability", cia},
}

// levels40 puts a number on each value, the most severe the lowest, so that a
// difference is a severity distance. SI and SA begin at 0.1 as SC does: 0 is
// Safety, a value of modified metrics alone.
//
// These numbers and all below are variables, never constants: Go works
// constants out exactly, and FIRST's calculator, whose digits these are to
// be, adds floating point.
var levels40 = map[string]map[string]float64{
	"AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
	"PR": {"N": 0.0, "L": 0.1, "H": 0.2},
	"UI": {"N": 0.0, "P": 0.1, "A": 0.2},

	"AC": {"L": 0.0, "H": 0.1},
	"AT": {"N": 0.0, "P": 0.1},

	"VC": {"H": 0.0, "L": 0.1, "N": 0.2},
	"VI": {"H": 0.0, "L": 0.1, "N": 0.2},
	"VA": {"H": 0.0, "L": 0.1, "N": 0.2},

	"SC": {"H": 0.1, "L": 0.2, "N": 0.3},
	"SI": {"H": 0.1, "L": 0.2, "N": 0.3},
	"SA": {"H": 0.1, "L": 0.2, "N": 0.3},
}

// step40 is the distance of one level.
var step40 = 0.1

// set40 is an equivalence set of the specification: its metrics, and by its
// level the highest vectors and the depth, in steps.
type set40 struct {
	metrics []string
	highest [][]Vector
	depth   []float64
}

// sets40 are EQ1 to EQ4 (EQ5 is Exploit Maturity, no base metric). EQ3 has
// EQ6 in it: without security requirements that is 0 at the levels 0 and 1,
// and 1 at 2. Level 0 of EQ4 is Safety, and no base vector has it.
var sets40 = [4]set40{
	{
		metrics: []string{"AV", "PR", "UI"},
		highest: [][]Vector{
			{{"AV": "N", "PR": "N", "UI": "N"}},
			{{"AV": "A", "PR": "N", "UI": "N"}, {"AV": "N", "PR": "L", "UI": "N"}, {"AV": "N", "PR": "N", "UI": "P"}},
			{{"AV": "P", "PR": "N", "UI": "N"}, {"AV": "A", "PR": "L", "UI": "P"}},
		},
		depth: []float64{1, 4, 5},
	},
	{
		metrics: []string{"AC", "AT"},
		highest: [][]Vector{
			{{"AC": "L", "AT": "N"}},
			{{"AC": "H", "AT": "N"}, {"AC": "L", "AT": "P"}},
		},
		depth: []float64{1, 2},
	},
	{
		metrics: []string{"VC", "VI", "VA"},
		highest: [][]Vector{
			{{"VC": "H", "VI": "H", "VA": "H"}},
			{{"VC": "L", "VI": "H", "VA": "H"}, {"VC": "H", "VI": "L", "VA": "H"}},
			{{"VC": "L", "VI": "L", "VA": "L"}},
		},
		depth: []float64{7, 8, 10},
	},
	{
		metrics: []string{"SC", "SI", "SA"},
		highest: [][]Vector{
			nil,
			{{"SC": "H", "SI": "H", "SA": "H"}},
			{{"SC": "L", "SI": "L", "SA": "L"}},
		},
		depth: []float64{0, 5, 4},
	},
}

// macro40 is v's MacroVector: the level of each equivalence set of the
// specification, EQ1 first. What a base vector does not say is the worst:
// Exploit Maturity is Attacked, the security requirements are High.
func macro40(v Vector) [6]int {
	var m [6]int
	switch av, pr, ui := v["AV"] == "N", v["PR"] == "N", v["UI"] == "N"; {
	case av && pr && ui:
		m[0] = 0
	case (av || pr || ui) && v["AV"] != "P":
		m[0] = 1
	default:
		m[0] = 2
	}
	if v["AC"] != "L" || v["AT"] != "N" {
		m[1] = 1
	}
	switch vc, vi, va := v["VC"] == "H", v["VI"] == "H", v["VA"] == "H"; {
	case vc && vi:
		m[2] = 0
	case vc || vi || va:
		m[2] = 1
	default:
		m[2], m[5] = 2, 1
	}
	m[3] = 2
	if v["SC"] == "H" || v["SI"] == "H" || v["SA"] == "H" {
		m[3] = 1
	}
	return m
}

// lookup40 is the score of a MacroVector, false for one there is not.
func lookup40(m [6]int) (float64, bool) {
	var key [6]byte
	for i, level := range m {
		key[i] = '0' + byte(level)
	}
	score, ok := table40[string(key[:])]
	return score, ok
}

// lower40 is the score of the next lower MacroVector of m in set eq (0 is
// EQ1), false when there is none.
func lower40(m [6]int, eq int) (float64, bool) {
	if eq != 2 {
		m[eq]++
		return lookup40(m)
	}
	// EQ3 and EQ6 go down together
	by3, by6 := m, m
	by3[2]++
	by6[5]++
	switch m[2] {
	case 0: // two ways: the one with the higher score
		s3, ok3 := lookup40(by3)
		s6, ok6 := lookup40(by6)
		if ok6 && s6 > s3 {
			return s6, true
		}
		return s3, ok3
	case 1:
		return lookup40(by6)
	}
	return 0, false
}

// distance is how far v is under the highest vector h, false when v is more
// severe than h in one of the metrics.
func (s set40) distance(v, h Vector) (float64, bool) {
	sum := 0.0
	for _, k := range s.metrics {
		d := levels40[k][v[k]] - levels40[k][h[k]]
		if d < 0 {
			return 0, false
		}
		sum += d
	}
	return sum, true
}

// firstScore40 is the CVSS 4.0 base score (CVSS-B) of the complete vector v.
// It takes the floating-point steps of cvss_score.js (testdata/first) in
// their order, so that a score that ends on a half is rounded as FIRST's
// calculator rounds it.
//
// Every product is a float64(a * b): without the conversion the compiler may
// join it with the sum around it into one step, on arm64 and on amd64 from
// GOAMD64=v3, and the last digit can then be another.
func firstScore40(v Vector) float64 {
	impact := false
	for _, k := range []string{"VC", "VI", "VA", "SC", "SI", "SA"} {
		impact = impact || v[k] != "N"
	}
	if !impact {
		return 0
	}
	macro := macro40(v)
	value, _ := lookup40(macro)

	// for each set, the part of the way to the next lower MacroVector's score
	// that v is under the highest vector of its own
	sum, lower := 0.0, 0.0
	for i, set := range sets40 {
		next, ok := lower40(macro, i)
		if !ok {
			continue
		}
		lower++
		level := macro[i]
		for _, h := range set.highest[level] {
			// the first that is nowhere less severe than v
			if dist, ok := set.distance(v, h); ok {
				part := dist / float64(set.depth[level]*step40)
				sum += float64((value - next) * part)
				break
			}
		}
	}
	// EQ5 has no distance without a threat metric, and counts in the mean
	if _, ok := lower40(macro, 4); ok {
		lower++
	}
	if lower > 0 {
		value -= sum / lower
	}
	return round40(min(max(value, 0), 10))
}

// round40 is x to one decimal as Math.round(x * 10) / 10 has it: a half goes
// up, and it is looked for in the number itself, not in one with 0.5 added.
func round40(x float64) float64 {
	tenths := float64(x * 10)
	down := math.Floor(tenths)
	if tenths-down >= 0.5 {
		down++
	}
	return down / 10
}

// twins are the metrics that mean the same under another key: 3.1's impact is
// the one on the vulnerable system.
var twins = [][2]string{{"C", "VC"}, {"I", "VI"}, {"A", "VA"}}

// Twin is the metric of version that means the same as key of the other
// version: the same key, or C, I, A and VC, VI, VA. "" for none.
func Twin(key, version string) string {
	if _, ok := MetricOf(version, key); ok {
		return key
	}
	for _, t := range twins {
		for i, k := range t {
			if k != key {
				continue
			}
			if _, ok := MetricOf(version, t[1-i]); ok {
				return t[1-i]
			}
		}
	}
	return ""
}

// Carry is v in another version with only what means the same there: AV, AC,
// PR, UI:N, and C, I, A as VC, VI, VA. The rest stays unpicked: UI:R is
// neither Passive nor Active.
func Carry(v Vector, version string) Vector {
	out := New(version)
	for _, m := range v.Metrics() {
		if k := Twin(m.Key, version); Valid(version, k, v[m.Key]) {
			out[k] = v[m.Key]
		}
	}
	return out
}
