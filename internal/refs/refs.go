// Package refs reads the IDs of weaknesses and vulnerabilities (CWE, OWASP,
// CVE) and knows their names and pages. The lists are built in.
package refs

import (
	"bytes"
	_ "embed"
	"encoding/csv"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode"
)

// The kinds of a Ref.
const (
	CWE   = "CWE"
	OWASP = "OWASP"
	CVE   = "CVE"
)

// Ref is one reference. Name is "" for a CVE, for an entry of the API Security
// Top 10 (its site states no licence to copy the names) and for a CWE the
// built-in list does not have.
type Ref struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	URL  string `json:"url,omitempty"`
}

var (
	cweRe   = regexp.MustCompile(`(?i)^CWE[- ]?0*([1-9][0-9]{0,5})$`)
	cveRe   = regexp.MustCompile(`(?i)^CVE[- ]?(1999|2[0-9]{3})[- ]([0-9]{4,19})$`)
	owaspRe = regexp.MustCompile(`(?i)^(API|A)0*([1-9]|10)[-: ](2[0-9]{3})$`)
	// likeOWASP is the form of an OWASP ID, whether there is such an entry or
	// not.
	likeOWASP = regexp.MustCompile(`(?i)^(API|A)[0-9]+[-: ][0-9]{4}$`)
)

// owaspYears are the lists taken: the prefix of their IDs and their year.
var owaspYears = []struct{ prefix, year string }{{"A", "2021"}, {"A", "2025"}, {"API", "2023"}}

// maxShown is how much of a text that is no ID its refusal repeats.
const maxShown = 80

// Parse gives the ID in the one spelling YARS stores: CWE-89, A03:2021,
// API1:2023, CVE-2024-3094. Letter case, spaces around it, leading zeros (of
// a CWE or OWASP number) and the sign between the parts do not count.
func Parse(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("the ID is empty")
	}
	if m := cweRe.FindStringSubmatch(s); m != nil {
		return "CWE-" + m[1], nil
	}
	if m := cveRe.FindStringSubmatch(s); m != nil {
		return "CVE-" + m[1] + "-" + m[2], nil
	}
	if m := owaspRe.FindStringSubmatch(s); m != nil {
		for _, l := range owaspYears {
			if strings.EqualFold(m[1], l.prefix) && m[3] == l.year {
				n, _ := strconv.Atoi(m[2])
				return owaspID(l.prefix, n, l.year), nil
			}
		}
	}
	if likeOWASP.MatchString(s) {
		return "", fmt.Errorf("%s is not in the OWASP Top 10 of 2021 or 2025 or the API Security Top 10 of 2023", shown(s))
	}
	return "", fmt.Errorf("%s is not a CWE, OWASP or CVE ID (CWE-89, A03:2021, CVE-2024-3094)", shown(s))
}

// owaspID is the ID of entry n of an OWASP list, as the list itself writes it.
func owaspID(prefix string, n int, year string) string {
	if prefix == "A" {
		return fmt.Sprintf("A%02d:%s", n, year)
	}
	return fmt.Sprintf("%s%d:%s", prefix, n, year)
}

// shown is s on one line, cut to maxShown characters and an …. What does not
// print is a space: a hidden text-direction character would turn the rest of
// the message around.
func shown(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > maxShown {
		return string(r[:maxShown]) + "…"
	}
	return s
}

// Of is the reference with the ID id, written as Parse gives it; false for
// any other text.
func Of(id string) (Ref, bool) {
	if p, err := Parse(id); err != nil || p != id {
		return Ref{}, false
	}
	switch kind, n, _ := strings.Cut(id, "-"); kind {
	case CWE:
		return Ref{Kind: CWE, ID: id, Name: lists().cwe[n], URL: "https://cwe.mitre.org/data/definitions/" + n + ".html"}, true
	case CVE:
		return Ref{Kind: CVE, ID: id, URL: "https://www.cve.org/CVERecord?id=" + id}, true
	}
	return owasp(id), true
}

// owasp is the OWASP entry id, with the name and page the list has.
func owasp(id string) Ref {
	e := lists().owasp[id]
	return Ref{Kind: OWASP, ID: id, Name: e.name, URL: e.url}
}

// Split parts a finding's texts into the references, each once and in their
// order, and the texts that are none.
func Split(items []string) (known []Ref, other []string) {
	seen := map[string]bool{}
	for _, s := range items {
		r, ok := Of(s)
		if !ok {
			other = append(other, s)
			continue
		}
		if !seen[r.ID] {
			seen[r.ID] = true
			known = append(known, r)
		}
	}
	return known, other
}

// OWASPList is every OWASP entry (30), list by list, by number.
func OWASPList() []Ref {
	var out []Ref
	for _, l := range owaspYears {
		for n := 1; n <= 10; n++ {
			out = append(out, owasp(owaspID(l.prefix, n, l.year)))
		}
	}
	return out
}

// The lists: a comment line, then one entry a line. cwe.csv is made by
// mklists; owasp.csv is copied by hand, the name from the heading of the
// entry's page and the address from its canonical link. Which OWASP IDs there
// are says owaspYears, not the file.
var (
	//go:embed cwe.csv
	cweCSV []byte
	//go:embed owasp.csv
	owaspCSV []byte
)

type entry struct{ name, url string }

type names struct {
	cwe   map[string]string // by number
	owasp map[string]entry  // by ID
}

// lists are the two files, read once. One that does not read is a broken
// build: TestLists reads them.
var lists = sync.OnceValue(func() names {
	l := names{cwe: map[string]string{}, owasp: map[string]entry{}}
	rows, err := read(cweCSV, 2)
	if err != nil {
		panic("refs: cwe.csv: " + err.Error())
	}
	for _, r := range rows {
		l.cwe[r[0]] = r[1]
	}
	if rows, err = read(owaspCSV, 3); err != nil {
		panic("refs: owasp.csv: " + err.Error())
	}
	for _, r := range rows {
		l.owasp[r[0]] = entry{name: r[1], url: r[2]}
	}
	return l
})

// read gives the rows of a list, each of fields values.
func read(list []byte, fields int) ([][]string, error) {
	r := csv.NewReader(bytes.NewReader(list))
	r.Comment, r.FieldsPerRecord = '#', fields
	return r.ReadAll()
}
