package wstg

import (
	"regexp"
	"strings"
	"testing"
	"unicode"
)

// The built-in list reads, and is whole: the numbers are those counted in the
// guide's own checklist, which has WSTG-INPV-13 twice.
func TestList(t *testing.T) {
	clean := func(what, name string) {
		t.Helper()
		if name == "" || strings.TrimSpace(name) != name || strings.ContainsFunc(name, unicode.IsControl) {
			t.Errorf("%s: name %q", what, name)
		}
	}
	key, number := regexp.MustCompile(`^[A-Z]{4}$`), regexp.MustCompile(`^[0-9]{2}$`)
	keys, ids := map[string]bool{}, map[string]string{}
	for _, c := range Chapters() {
		if !key.MatchString(c.Key) || keys[c.Key] || len(c.Tests) == 0 {
			t.Errorf("chapter %q, there before: %v, %d tests", c.Key, keys[c.Key], len(c.Tests))
		}
		keys[c.Key] = true
		clean(c.Key, c.Name)
		last := ""
		for _, x := range c.Tests {
			n, ok := strings.CutPrefix(x.ID, "WSTG-"+c.Key+"-")
			if !ok || !number.MatchString(n) || n <= last {
				t.Errorf("%s in %s after %q", x.ID, c.Key, last)
			}
			last = n
			clean(x.ID, x.Name)
			ids[x.ID] = x.Name
		}
	}
	if len(keys) != 12 || len(ids) != 97 {
		t.Errorf("%d chapters and %d tests, want 12 and 97", len(keys), len(ids))
	}
	// as the guide's file has them
	for id, name := range map[string]string{
		"WSTG-INFO-01": "Conduct Search Engine Discovery Reconnaissance for Information Leakage",
		"WSTG-INPV-05": "Testing for SQL Injection",
		"WSTG-INPV-13": "Testing for Buffer Overflow / Testing for Format String Injection",
		"WSTG-APIT-01": "Testing GraphQL",
	} {
		if ids[id] != name {
			t.Errorf("%s: name %q, want %q", id, ids[id], name)
		}
	}
}

func TestKnown(t *testing.T) {
	for id, want := range map[string]bool{
		"WSTG-INPV-13": true, "WSTG-APIT-01": true,
		"": false, "WSTG-INPV": false, "wstg-inpv-13": false, "WSTG-INPV-20": false, " WSTG-INPV-13": false,
	} {
		if Known(id) != want {
			t.Errorf("%q: %v", id, !want)
		}
	}
}

// The list says itself where it is from and under which licence.
func TestListNamesItsSource(t *testing.T) {
	if want := "OWASP Web Security Testing Guide 4.2 · CC BY-SA 4.0"; Credit != want {
		t.Errorf("credit %q, want %q", Credit, want)
	}
	for _, want := range []string{"# OWASP Web Security Testing Guide " + Version, "https://github.com/OWASP/wstg/tree/v" + Version, "https://creativecommons.org/licenses/by-sa/4.0/", "LICENSE.txt"} {
		if !strings.Contains(string(listYAML), want) {
			t.Errorf("list.yaml lacks %q", want)
		}
	}
}
