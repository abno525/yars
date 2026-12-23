package main

import (
	"strings"
	"testing"
)

const head = `<?xml version="1.0" encoding="UTF-8"?>
<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7" Name="CWE" Version="9.9" Date="2099-01-02">
`

// catalogOf is a catalog in the form of MITRE's, its entries invented.
func catalogOf(rows ...string) string {
	return head + "<Weaknesses>\n" + strings.Join(rows, "\n") + "\n</Weaknesses>\n" +
		`<Categories><Category ID="4" Name="No weakness" Status="Draft"/></Categories>` + "\n</Weakness_Catalog>\n"
}

const (
	beta  = `<Weakness ID="12" Name="Beta" Abstraction="Base" Status="Draft"><Description>Text.</Description></Weakness>`
	alpha = `<Weakness ID="7" Name="Alpha &quot;quoted&quot;, with a comma" Abstraction="Base" Status="Stable"/>`
	gone  = `<Weakness ID="9" Name="DEPRECATED: Gamma" Abstraction="Base" Status="Deprecated"/>`
)

func TestList(t *testing.T) {
	got, err := list(strings.NewReader(catalogOf(beta, gone, alpha)), 2)
	if err != nil {
		t.Fatal(err)
	}
	if want := "# CWE 9.9, 2099-01-02\n7,\"Alpha \"\"quoted\"\", with a comma\"\n12,Beta\n"; string(got) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	for _, c := range []struct{ name, in, want string }{
		{"too few rows, the deprecated one not counted", catalogOf(alpha, gone), "1 weaknesses, fewer than 2"},
		{"no version", strings.Replace(catalogOf(alpha, beta), `Version="9.9"`, "", 1), "no version or date"},
		{"no date", strings.Replace(catalogOf(alpha, beta), `Date="2099-01-02"`, "", 1), "no version or date"},
		{"no name", catalogOf(alpha, strings.Replace(beta, "Beta", " ", 1)), "CWE-12 has no name"},
		{"no number", catalogOf(alpha, strings.Replace(beta, `ID="12"`, "", 1)), "a weakness has no number"},
		{"a number twice", catalogOf(alpha, beta, beta), "CWE-12 is there twice"},
		{"another file", "<rss></rss>", "Weakness_Catalog"},
		{"a file cut off", head, "EOF"},
	} {
		if got, err := list(strings.NewReader(c.in), 2); err == nil || !strings.Contains(err.Error(), c.want) || got != nil {
			t.Errorf("%s: %q, %v; want the error %q", c.name, got, err, c.want)
		}
	}
}
