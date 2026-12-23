package cvss

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"math"
	"math/big"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The tests here read FIRST's files (testdata/first/SOURCE), never the
// network.

func readFirst(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/first/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// each40 calls f with each of the 104,976 complete base vectors, the last
// metric changing fastest. It is one Vector all the time.
func each40(f func(v Vector)) {
	v := New(V40)
	var pick func(i int)
	pick = func(i int) {
		if i == len(metrics40) {
			f(v)
			return
		}
		for _, val := range metrics40[i].Values {
			v[metrics40[i].Key] = val.Code
			pick(i + 1)
		}
	}
	pick(0)
}

// firstOrder is metrics.js: the values of each metric, the most severe first
// for the base ones. keys has the metrics in the file's order.
func firstOrder(t *testing.T) (order map[string][]string, keys []string) {
	t.Helper()
	order = map[string][]string{}
	for _, m := range regexp.MustCompile(`(?m)^\s*"(\w+)":\s*\[(.*)\],$`).FindAllStringSubmatch(readFirst(t, "metrics.js"), -1) {
		keys = append(keys, m[1])
		for _, v := range strings.Split(m[2], ",") {
			order[m[1]] = append(order[m[1]], strings.Trim(v, ` "`))
		}
	}
	return order, keys
}

// firstLookup is cvss_lookup.js: the score of each MacroVector, as written.
func firstLookup(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, m := range regexp.MustCompile(`"(\d+)":\s*([\d.]+)`).FindAllStringSubmatch(readFirst(t, "cvss_lookup.js"), -1) {
		if _, dup := out[m[1]]; dup {
			t.Fatalf("cvss_lookup.js has %s twice", m[1])
		}
		out[m[1]] = m[2]
	}
	return out
}

// firstLevels gives f each level of max_composed.js or max_severity.js: "eq1
// 2", with the level of EQ6 behind the one of EQ3 ("eq3 01"), and what the
// file has for it.
func firstLevels(t *testing.T, name string, f func(level, text string)) {
	t.Helper()
	set := regexp.MustCompile(`^\s*"(eq\d)(?:eq6)?": \{`)
	level := regexp.MustCompile(`^\s*(\d): (.*)$`)
	second := regexp.MustCompile(`"?(\d)"?: (\[[^\]]*\]|\d+)`)
	in := ""
	for _, l := range strings.Split(readFirst(t, name), "\n") {
		if m := set.FindStringSubmatch(l); m != nil {
			in = m[1]
			continue
		}
		m := level.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		if !strings.HasPrefix(m[2], "{") {
			f(in+" "+m[1], m[2])
			continue
		}
		for _, s := range second.FindAllStringSubmatch(m[2], -1) {
			f(in+" "+m[1]+s[1], s[2])
		}
	}
}

// firstHighest is max_composed.js: the highest vectors of each level.
func firstHighest(t *testing.T) map[string][]string {
	t.Helper()
	quoted := regexp.MustCompile(`"([^"]*)"`)
	out := map[string][]string{}
	firstLevels(t, "max_composed.js", func(level, text string) {
		for _, m := range quoted.FindAllStringSubmatch(text, -1) {
			out[level] = append(out[level], m[1])
		}
	})
	return out
}

// firstDepth is max_severity.js: the depth of each level.
func firstDepth(t *testing.T) map[string]int {
	t.Helper()
	out := map[string]int{}
	firstLevels(t, "max_severity.js", func(level, text string) {
		n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(text), ","))
		if err != nil {
			t.Fatalf("max_severity.js, %s: %v", level, err)
		}
		out[level] = n
	})
	return out
}

// The metrics, their order, their names and values are those of FIRST's
// calculator. The impact metrics have the values the other way round, None
// first, as those of 3.1.
func TestMetrics40AreFirsts(t *testing.T) {
	order, keys := firstOrder(t)
	if len(keys) < len(metrics40) {
		t.Fatalf("metrics.js: %d metrics read", len(keys))
	}
	// cvss_config.js up to its second top group: a name stands in the key, as
	// "Attack Vector (AV)", its values the same way four spaces further in
	base, _, ok := strings.Cut(readFirst(t, "cvss_config.js"), `"Supplemental Metrics"`)
	if !ok {
		t.Fatal("cvss_config.js has no end of the base metrics")
	}
	names, values, group, metric := map[string]string{}, map[string]map[string]string{}, "", ""
	line := regexp.MustCompile(`^( +)"([\w ]+?)(?: \((\w+)\))?": \{$`)
	for _, l := range strings.Split(base, "\n") {
		m := line.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		switch len(m[1]) {
		case 6:
			group, _, _ = strings.Cut(m[2], "Impact Metrics")
			if group == m[2] {
				group = ""
			}
		case 8:
			metric = m[3]
			names[metric], values[metric] = group+m[2], map[string]string{}
		case 12:
			values[metric][m[3]] = m[2]
		}
	}
	if len(names) != len(metrics40) {
		t.Errorf("cvss_config.js names %d base metrics, the code %d", len(names), len(metrics40))
	}
	for i, m := range metrics40 {
		if keys[i] != m.Key {
			t.Errorf("metric %d is %s, FIRST's %s", i+1, m.Key, keys[i])
		}
		if names[m.Key] != m.Name {
			t.Errorf("%s is %q, FIRST's %q", m.Key, m.Name, names[m.Key])
		}
		var codes []string
		for _, v := range m.Values {
			codes = append(codes, v.Code)
			if values[m.Key][v.Code] != v.Name {
				t.Errorf("%s:%s is %q, FIRST's %q", m.Key, v.Code, v.Name, values[m.Key][v.Code])
			}
		}
		if i >= 5 {
			slices.Reverse(codes)
		}
		if !slices.Equal(codes, order[m.Key]) || len(codes) != len(values[m.Key]) {
			t.Errorf("%s has %v, FIRST's %v", m.Key, codes, order[m.Key])
		}
	}
}

func TestTable40IsFirsts(t *testing.T) {
	first := firstLookup(t)
	if len(first) == 0 {
		t.Fatal("no entry read from cvss_lookup.js")
	}
	for k, text := range first {
		want, err := strconv.ParseFloat(text, 64)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := table40[k]; !ok || got != want {
			t.Errorf("%s: %v (there: %v), FIRST's %s", k, got, ok, text)
		}
	}
	for k := range table40 {
		if _, ok := first[k]; !ok {
			t.Errorf("%s is not in FIRST's table", k)
		}
	}
}

// The highest vectors and the depths of the levels base metrics reach are
// FIRST's, in the same order, and each vector is at or under one of them.
func TestHighest40IsFirsts(t *testing.T) {
	highest, depth := firstHighest(t), firstDepth(t)
	reached := map[string]bool{}
	each40(func(v Vector) {
		macro := macro40(v)
		for i, set := range sets40 {
			level := macro[i]
			key := "eq" + strconv.Itoa(i+1) + " " + strconv.Itoa(level)
			if i == 2 {
				key += strconv.Itoa(macro[5])
			}
			if !slices.ContainsFunc(set.highest[level], func(h Vector) bool {
				_, ok := set.distance(v, h)
				return ok
			}) {
				t.Fatalf("%v: no highest vector of %s is above it", v, key)
			}
			if reached[key] {
				continue
			}
			reached[key] = true
			var want, got []string
			for _, h := range highest[key] {
				if i == 2 {
					// the requirements are High when they are not given, and so
					// at no distance
					cut, ok := strings.CutSuffix(h, "CR:H/IR:H/AR:H/")
					if !ok {
						t.Errorf("%s: %s wants a requirement that is not High", key, h)
					}
					h = cut
				}
				want = append(want, h)
			}
			for _, h := range set.highest[level] {
				s := ""
				for _, k := range set.metrics {
					s += k + ":" + h[k] + "/"
				}
				got = append(got, s)
			}
			if len(want) == 0 || !slices.Equal(got, want) {
				t.Errorf("%s: highest %v, FIRST's %v", key, got, want)
			}
			if d := depth[key]; d == 0 || set.depth[level] != float64(d) {
				t.Errorf("%s: depth %v, FIRST's %d", key, set.depth[level], d)
			}
		}
	})
	if len(reached) != 3+2+3+2 {
		t.Errorf("base metrics reach %d levels: %v", len(reached), reached)
	}
}

// The levels are those of cvss_score.js. Safety (S) is a value of the
// modified metrics alone.
func TestLevels40AreFirsts(t *testing.T) {
	pair := regexp.MustCompile(`["'](\w)["']: ([\d.]+)`)
	src, seen := readFirst(t, "cvss_score.js"), 0
	for _, m := range regexp.MustCompile(`(\w+)_levels = \{(.*)\}`).FindAllStringSubmatch(src, -1) {
		got, ok := levels40[m[1]]
		if !ok {
			continue // a requirement or the threat
		}
		seen++
		n := 0
		for _, p := range pair.FindAllStringSubmatch(m[2], -1) {
			if p[1] == "S" {
				continue
			}
			n++
			want, err := strconv.ParseFloat(p[2], 64)
			if err != nil {
				t.Fatal(err)
			}
			if l, ok := got[p[1]]; !ok || l != want {
				t.Errorf("%s:%s is %v, FIRST's %s", m[1], p[1], l, p[2])
			}
		}
		if n != len(got) {
			t.Errorf("%s has %d levels, FIRST's %d", m[1], len(got), n)
		}
	}
	if seen != len(metrics40) || len(levels40) != len(metrics40) {
		t.Errorf("levels of %d metrics read, the code has %d", seen, len(levels40))
	}
}

// Every base vector has the score FIRST's calculator gives it, to the digit.
func TestScore40Official(t *testing.T) {
	b, err := os.ReadFile("testdata/first/scores.txt")
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("scores.txt is missing, so the scores are not compared with those of FIRST's calculator. To make it, in internal/cvss/testdata/first: node gen.js scores > scores.txt")
	}
	if err != nil {
		t.Fatal(err)
	}
	const perLine = 729
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(lines) != 144 {
		t.Fatalf("%d lines, want 144", len(lines))
	}
	for i, l := range lines {
		if _, scores, _ := strings.Cut(l, " "); len(scores) != 2*perLine {
			t.Fatalf("line %d has %d digits, want %d", i+1, len(scores), 2*perLine)
		}
	}
	n, wrong := 0, 0
	each40(func(v Vector) {
		how, scores, _ := strings.Cut(lines[n/perLine], " ")
		at := 2 * (n % perLine)
		n++
		if wrong > 20 {
			return
		}
		text := v.String()
		if !strings.HasPrefix(text, "CVSS:4.0/"+how+"/VC:") {
			t.Fatalf("the line of %s starts with %s", text, how)
		}
		want, err := strconv.ParseUint(scores[at:at+2], 16, 8)
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		if got := score40(v); FormatScore(got) != FormatScore(float64(want)/10) {
			wrong++
			t.Errorf("%s: %v, FIRST's %s", text, got, FormatScore(float64(want)/10))
		}
	})
	if n != len(lines)*perLine {
		t.Errorf("%d vectors compared", n)
	}
}

// specMacro40 is the MacroVector by the tables 24 to 29 of the specification,
// each constraint as it is written there. Exploit Maturity and the
// requirements are not given: Attacked and High.
func specMacro40(t *testing.T, v Vector) string {
	av, pr, ui := v["AV"] == "N", v["PR"] == "N", v["UI"] == "N"
	acat := v["AC"] == "L" && v["AT"] == "N"
	vc, vi, va := v["VC"] == "H", v["VI"] == "H", v["VA"] == "H"
	sub := v["SC"] == "H" || v["SI"] == "H" || v["SA"] == "H"
	macro := ""
	for i, levels := range [][]bool{
		{av && pr && ui, (av || pr || ui) && !(av && pr && ui) && v["AV"] != "P", v["AV"] == "P" || !(av || pr || ui)},
		{acat, !acat},
		{vc && vi, !(vc && vi) && (vc || vi || va), !(vc || vi || va)},
		{false, sub, !sub}, // 0 is Safety, a value of modified metrics
		{true, false, false},
		{vc || vi || va, !vc && !vi && !va},
	} {
		level := slices.Index(levels, true)
		if level < 0 || slices.Contains(levels[level+1:], true) {
			t.Fatalf("%s: EQ%d has the levels %v", v.String(), i+1, levels)
		}
		macro += strconv.Itoa(level)
	}
	return macro
}

// A second scorer, in exact fractions: the method of the specification's
// section 8.2 with the table, the highest vectors and the depths of FIRST's
// files, and nothing of v40.go. Which way a MacroVector of EQ3 0 and EQ6 0
// goes down is in cvss_score.js alone: the one with the higher score.
//
// The scores are the same to the digit. Only where the exact one ends on a
// half may the calculator's floating point fall to the tenth under it.
func TestScore40Exact(t *testing.T) {
	order, _ := firstOrder(t)
	depth := firstDepth(t)
	table := map[string]*big.Rat{}
	for k, s := range firstLookup(t) {
		r, ok := new(big.Rat).SetString(s)
		if !ok {
			t.Fatalf("%s: %s is no number", k, s)
		}
		table[k] = r
	}
	highest := map[string][]Vector{}
	for level, texts := range firstHighest(t) {
		for _, s := range texts {
			h := Vector{}
			for _, part := range strings.Split(strings.Trim(s, "/"), "/") {
				k, val, _ := strings.Cut(part, ":")
				h[k] = val
			}
			highest[level] = append(highest[level], h)
		}
	}
	// distance is the number of steps from the first highest vector of level
	// that is nowhere less severe than v
	distance := func(v Vector, level string, metrics ...string) int {
	next:
		for _, h := range highest[level] {
			sum := 0
			for _, k := range metrics {
				d := slices.Index(order[k], v[k]) - slices.Index(order[k], h[k])
				if d < 0 {
					continue next
				}
				sum += d
			}
			return sum
		}
		t.Fatalf("%s: no highest vector of %s is above it", v.String(), level)
		return 0
	}
	lower := func(macro string, eq int) string {
		b := []byte(macro)
		b[eq-1]++
		return string(b)
	}

	n, halves, down, wrong := 0, 0, 0, 0
	reached := map[string]bool{}
	each40(func(v Vector) {
		n++
		if wrong > 20 {
			return
		}
		want, half := int64(0), false
		if v["VC"] != "N" || v["VI"] != "N" || v["VA"] != "N" || v["SC"] != "N" || v["SI"] != "N" || v["SA"] != "N" {
			macro := specMacro40(t, v)
			reached[macro] = true
			value := table[macro]
			if value == nil {
				t.Fatalf("%s: %s is not in the table", v.String(), macro)
			}
			joint := table[lower(macro, 6)]
			if macro[2] == '0' {
				if other := table[lower(macro, 3)]; other.Cmp(joint) > 0 {
					joint = other
				}
			}
			sum, sets := new(big.Rat), int64(0)
			for _, s := range []struct {
				next  *big.Rat // nil when there is no lower MacroVector
				steps int
				level string
			}{
				{table[lower(macro, 1)], distance(v, "eq1 "+macro[:1], "AV", "PR", "UI"), "eq1 " + macro[:1]},
				{table[lower(macro, 2)], distance(v, "eq2 "+macro[1:2], "AC", "AT"), "eq2 " + macro[1:2]},
				{joint, distance(v, "eq3 "+macro[2:3]+macro[5:], "VC", "VI", "VA"), "eq3 " + macro[2:3] + macro[5:]},
				{table[lower(macro, 4)], distance(v, "eq4 "+macro[3:4], "SC", "SI", "SA"), "eq4 " + macro[3:4]},
				{table[lower(macro, 5)], 0, "eq5 " + macro[4:5]},
			} {
				if s.next == nil {
					continue
				}
				sets++
				d := new(big.Rat).Sub(value, s.next)
				sum.Add(sum, d.Mul(d, big.NewRat(int64(s.steps), int64(depth[s.level]))))
			}
			tenths := new(big.Rat).Sub(value, sum.Quo(sum, big.NewRat(sets, 1)))
			tenths.Mul(tenths, big.NewRat(10, 1))
			if tenths.Sign() < 0 || tenths.Cmp(big.NewRat(100, 1)) > 0 {
				t.Fatalf("%s: %s tenths", v.String(), tenths)
			}
			half = tenths.Denom().Int64() == 2
			tenths.Add(tenths, big.NewRat(1, 2))
			want = new(big.Int).Quo(tenths.Num(), tenths.Denom()).Int64()
		}
		got := int64(math.Round(float64(score40(v) * 10)))
		if half {
			halves++
			if got == want-1 {
				down++
				return
			}
		}
		if got != want {
			wrong++
			t.Errorf("%s: %d tenths, by the specification %d", v.String(), got, want)
		}
	})
	if n != 144*729 {
		t.Errorf("%d vectors scored", n)
	}
	t.Logf("%d vectors: %d end on an exact half, %d of them fall down; base metrics reach %d of the %d MacroVectors", n, halves, down, len(reached), len(table))
}

// Scores printed in "CVSS v4.0 Examples" (FIRST, version 1.10), of the vectors
// with base metrics alone: one with a Supplemental metric is not here. Left
// out are the three where the document has two base scores: CVE-2023-48228
// (page 16), CVE-2018-3652 (33) and CVE-2026-31431 (88). The 9.3 of
// CVE-2026-131524 is the table's; the 8.6 under it is named Base+Threat.
func TestScore40Known(t *testing.T) {
	for _, c := range []struct {
		page               int
		cve, vector, score string
	}{
		{4, "CVE-2022-41741", "AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "7.3"},
		{6, "CVE-2020-3549", "AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "7.7"},
		{7, "CVE-2023-3089", "AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N", "8.3"},
		{10, "CVE-2021-44714", "AV:L/AC:L/AT:N/PR:N/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", "4.6"},
		{11, "CVE-2022-21830", "AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", "5.1"},
		{12, "CVE-2022-22186", "AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", "6.9"},
		{13, "CVE-2023-21989", "AV:L/AC:L/AT:N/PR:H/UI:N/VC:N/VI:N/VA:N/SC:H/SI:N/SA:N", "5.9"},
		{15, "CVE-2020-3947", "AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", "9.4"},
		{19, "CVE-2026-131524", "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:L", "9.3"},
		{29, "CVE-2013-6014", "AV:A/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:H/SI:N/SA:H", "6.4"},
		{38, "CVE-2023-30545", "AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", "7.1"},
		{39, "CVE-2021-23846", "AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", "8.2"},
		{41, "CVE-2023-22394", "AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:L", "8.7"},
		{44, "CVE-2022-24682", "AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", "5.1"},
		{45, "CVE-2022-24682", "AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N", "5.1"},
		{46, "CVE-2020-0926", "AV:N/AC:L/AT:N/PR:L/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", "5.1"},
		{48, "CVE-2024-55228", "AV:N/AC:L/AT:N/PR:L/UI:A/VC:H/VI:H/VA:H/SC:L/SI:L/SA:N", "8.5"},
		{49, "CVE-2023-5602", "AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N", "5.1"},
		{50, "CVE-2022-20759", "AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "7.7"},
		{52, "CVE-2021-34724", "AV:L/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", "8.3"},
		{53, "CVE-2023-28311", "AV:L/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "8.5"},
		{58, "CVE-2022-20826", "AV:P/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "5.4"},
		{59, "CVE-2022-21500", "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", "8.7"},
		{61, "CVE-2021-32570", "AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", "6.9"},
		{62, "CVE-2022-26134", "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "9.3"},
		{63, "CVE-2023-20245", "AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:L/SA:N", "6.9"},
		{64, "CVE-2023-20245", "AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:L/SI:N/SA:H", "7.8"},
		{66, "CVE-2024-1233", "AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:L/SI:L/SA:L", "6.9"},
		{82, "CVE-2023-20048", "AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:N/SC:H/SI:L/SA:H", "6.4"},
		{84, "CVE-2023-30911", "AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:N/SC:H/SI:L/SA:H", "6.4"},
		{86, "CVE-2024-23897", "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", "10.0"},
		{90, "CVE-2026-42903", "AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N", "7.1"},
		{91, "CVE-2026-77810", "AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", "9.4"},
		{93, "CVE-2026-114938", "AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "9.2"},
	} {
		v, err := Parse("CVSS:4.0/" + c.vector)
		if err != nil {
			t.Fatalf("%s: %v", c.cve, err)
		}
		if got := FormatScore(score40(v)); got != c.score {
			t.Errorf("page %d, %s: %s, printed %s", c.page, c.cve, got, c.score)
		}
	}
}

// No product in v40.go can be joined with a sum: each stands in a float64()
// of its own, and there is no *=. CI has no machine where it would show.
func TestScore40Products(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "v40.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	products := 0
	var stack []ast.Node
	ast.Inspect(f, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		switch e := n.(type) {
		case *ast.BinaryExpr:
			if e.Op != token.MUL {
				break
			}
			products++
			call, ok := stack[len(stack)-1].(*ast.CallExpr)
			if ok {
				id, isIdent := call.Fun.(*ast.Ident)
				ok = isIdent && id.Name == "float64"
			}
			if !ok {
				t.Errorf("%s: a product outside float64()", fset.Position(e.Pos()))
			}
		case *ast.AssignStmt:
			if e.Tok == token.MUL_ASSIGN {
				t.Errorf("%s: *= may be joined with a sum", fset.Position(e.Pos()))
			}
		}
		stack = append(stack, n)
		return true
	})
	if products == 0 {
		t.Error("no product found: the score is not in v40.go")
	}
}
