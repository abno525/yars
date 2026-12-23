package refs

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

const notAnID = " is not a CWE, OWASP or CVE ID (CWE-89, A03:2021, CVE-2024-3094)"

// What people type for an ID is taken, and is one spelling afterwards.
func TestParse(t *testing.T) {
	for in, want := range map[string]string{
		"CWE-89":         "CWE-89",
		"cwe-89":         "CWE-89",
		"CWE 89":         "CWE-89",
		"cwe89":          "CWE-89",
		" CWE-089 ":      "CWE-89",
		"CWE-99999":      "CWE-99999",
		"a3:2021":        "A03:2021",
		"A03-2021":       "A03:2021",
		"A03 2021":       "A03:2021",
		"A10:2025":       "A10:2025",
		"api01:2023":     "API1:2023",
		"API10:2023":     "API10:2023",
		"cve-2024-3094":  "CVE-2024-3094",
		"CVE 2024 3094":  "CVE-2024-3094",
		"CVE-2024-0001":  "CVE-2024-0001",
		"CVE-1999-12345": "CVE-1999-12345",
	} {
		if got, err := Parse(in); err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
	const noOWASP = " is not in the OWASP Top 10 of 2021 or 2025 or the API Security Top 10 of 2023"
	for in, want := range map[string]string{
		"":                       "the ID is empty",
		" \t":                    "the ID is empty",
		"CWE-x":                  "CWE-x" + notAnID,
		"CWE-0":                  "CWE-0" + notAnID,
		"CWE-1234567":            "CWE-1234567" + notAnID,
		"A11:2021":               "A11:2021" + noOWASP,
		"A00:2021":               "A00:2021" + noOWASP,
		"A1:2017":                "A1:2017" + noOWASP,
		"API1:2021":              "API1:2021" + noOWASP,
		"A1:2023":                "A1:2023" + noOWASP,
		"CVE-24-1":               "CVE-24-1" + notAnID,
		"CVE-2024-123":           "CVE-2024-123" + notAnID,
		"CVE-1998-1234":          "CVE-1998-1234" + notAnID,
		"CWE-89\nCWE-90":         "CWE-89 CWE-90" + notAnID,
		"see\x1b[31m below":      "see [31m below" + notAnID,
		"\u202ex\u2066y\u2028z":  " x y z" + notAnID,
		strings.Repeat("ü", 500): strings.Repeat("ü", 80) + "…" + notAnID,
	} {
		if got, err := Parse(in); err == nil || err.Error() != want || got != "" {
			t.Errorf("%q: got %q, %v; want the error %q", in, got, err, want)
		}
	}
}

// The spelling Parse gives is the one it takes as it is.
func TestParseIsStable(t *testing.T) {
	for _, in := range []string{"cwe 0079", "a1-2025", "api01:2023", "API10-2023", "cve 2021 00044"} {
		id, err := Parse(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
		}
		if again, err := Parse(id); err != nil || again != id {
			t.Errorf("%q: %q, then %q, %v", in, id, again, err)
		}
	}
}

func TestOf(t *testing.T) {
	const cwe, cve = "https://cwe.mitre.org/data/definitions/89.html", "https://www.cve.org/CVERecord?id=CVE-2024-3094"
	if r, ok := Of("CWE-89"); !ok || r.Kind != CWE || r.ID != "CWE-89" || r.URL != cwe {
		t.Errorf("CWE: %+v, %v", r, ok)
	}
	if r, ok := Of("CVE-2024-3094"); !ok || r != (Ref{Kind: CVE, ID: "CVE-2024-3094", URL: cve}) {
		t.Errorf("CVE: %+v, %v", r, ok)
	}
	if r, ok := Of("CWE-99999"); !ok || r.Name != "" || r.URL != "https://cwe.mitre.org/data/definitions/99999.html" {
		t.Errorf("a CWE no list has: %+v, %v", r, ok)
	}
	rows, err := read(owaspCSV, 3)
	if err != nil {
		t.Fatal(err)
	}
	want := Ref{Kind: OWASP, ID: "A03:2021"}
	for _, row := range rows {
		if row[0] == want.ID {
			want.Name, want.URL = row[1], row[2]
		}
	}
	if r, ok := Of("A03:2021"); !ok || r != want {
		t.Errorf("OWASP: %+v, %v; want %+v", r, ok, want)
	}
	for _, id := range []string{"cwe-89", " CWE-89", "see below", ""} {
		if r, ok := Of(id); ok || r != (Ref{}) {
			t.Errorf("%q: %+v, %v", id, r, ok)
		}
	}
}

func TestSplit(t *testing.T) {
	const page = "https://example.com/advisory"
	known, other := Split([]string{"CWE-89", page, "CWE-89", "cwe-79"})
	if len(known) != 1 || known[0].ID != "CWE-89" || !slices.Equal(other, []string{page, "cwe-79"}) {
		t.Errorf("known %+v, other %q", known, other)
	}
	if known, other := Split(nil); known != nil || other != nil {
		t.Errorf("nothing: %+v, %q", known, other)
	}
}

// The built-in lists read, and hold what Of and the pages rely on. The API
// Security Top 10 has pages and no names: its site states no licence.
func TestLists(t *testing.T) {
	clean := func(id, name string) {
		t.Helper()
		if name == "" || strings.TrimSpace(name) != name || strings.ContainsFunc(name, unicode.IsControl) {
			t.Errorf("%s: name %q", id, name)
		}
	}
	list := OWASPList()
	if len(list) != 30 || list[0].ID != "A01:2021" || list[10].ID != "A01:2025" || list[29].ID != "API10:2023" {
		t.Errorf("%d OWASP entries: %+v", len(list), list)
	}
	for _, r := range list {
		if id, err := Parse(r.ID); err != nil || id != r.ID || r.Kind != OWASP {
			t.Errorf("%+v: %q, %v", r, id, err)
		}
		if api := strings.HasPrefix(r.ID, "API"); r.URL == "" || (r.Name == "") != api {
			t.Errorf("%s: name %q, address %q", r.ID, r.Name, r.URL)
		}
	}

	rows, err := read(owaspCSV, 3)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, row := range rows {
		if id, err := Parse(row[0]); err != nil || id != row[0] || seen[id] {
			t.Errorf("OWASP row %q: %q, %v, there before: %v", row, id, err, seen[id])
		}
		seen[row[0]] = true
		if !strings.HasPrefix(row[0], "API") {
			clean(row[0], row[1])
		}
		if !strings.HasPrefix(row[2], "https://owasp.org/") {
			t.Errorf("%s: address %q", row[0], row[2])
		}
	}
	if len(rows) != 30 {
		t.Errorf("%d OWASP rows", len(rows))
	}

	if rows, err = read(cweCSV, 2); err != nil {
		t.Fatal(err)
	}
	last := 0
	for _, row := range rows {
		n, err := strconv.Atoi(row[0])
		if err != nil || n <= last {
			t.Errorf("CWE row %q after %d: %v", row, last, err)
		}
		last = n
		if id, err := Parse("CWE-" + row[0]); err != nil || id != "CWE-"+row[0] {
			t.Errorf("CWE row %q: %q, %v", row, id, err)
		}
		clean("CWE-"+row[0], row[1])
	}
	if len(rows) < 900 {
		t.Errorf("%d CWE rows", len(rows))
	}

	// as MITRE's file and OWASP's pages have them
	for id, name := range map[string]string{
		"CWE-20":   "Improper Input Validation",
		"CWE-79":   "Improper Neutralization of Input During Web Page Generation",
		"CWE-89":   "Improper Neutralization of Special Elements used in an SQL Command",
		"CWE-639":  "Authorization Bypass Through User-Controlled Key",
		"CWE-918":  "Server-Side Request Forgery",
		"A03:2021": "Injection",
		"A10:2021": "Server-Side Request Forgery (SSRF)",
		"A09:2025": "Security Logging & Alerting Failures",
	} {
		if r, ok := Of(id); !ok || r.Name != name {
			t.Errorf("%s: name %q, want %q", id, r.Name, name)
		}
	}
}
