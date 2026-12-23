package cvss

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
