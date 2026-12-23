package finding

import (
	"slices"
	"testing"
)

// Every placeholder that has a value is filled, once, wherever it stands; the
// rest of the text is as it was.
func TestFill(t *testing.T) {
	values := map[string]string{"host": "api.acme.test", "url": "https://api.acme.test/login", "client": "Acme", "engagement": "Web test", "title": "HSTS"}
	for name, c := range map[string]struct {
		in     string
		values map[string]string
		want   string
	}{
		"all five":              {"{{host}} {{url}} {{client}} {{engagement}} {{title}}", values, "api.acme.test https://api.acme.test/login Acme Web test HSTS"},
		"in a code block":       {"```\nHost: {{host}}\n```\n", values, "```\nHost: api.acme.test\n```\n"},
		"twice in a line":       {"{{host}}, {{host}}", values, "api.acme.test, api.acme.test"},
		"in more brackets":      {"{{{host}}}", values, "{api.acme.test}"},
		"a value with another":  {"{{title}} {{host}}", map[string]string{"title": "{{host}} {{title}}", "host": "h"}, "{{host}} {{title}} h"},
		"two values make a new": {"{{title}}{{host}}", map[string]string{"title": "{{ur", "host": "l}}", "url": "u"}, "{{url}}"},
		"no value":              {"{{host}} {{client}}", map[string]string{"host": "h"}, "h {{client}}"},
		"an empty value":        {"{{host}}", map[string]string{"host": ""}, "{{host}}"},
		"no values at all":      {"{{host}}", nil, "{{host}}"},
		"another name":          {"{{config}}", map[string]string{"config": "x"}, "{{config}}"},
		"text":                  {"{{7*7}} {{ host }} {{Host}} {host}", values, "{{7*7}} {{ host }} {{Host}} {host}"},
	} {
		if got := Fill(c.in, c.values); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestUnfilled(t *testing.T) {
	for in, want := range map[string][]string{
		"{{title}} {{engagement}} {{client}} {{url}} {{host}}": {"title", "engagement", "client", "url", "host"},
		"{{url}} and {{host}} and {{url}}":                     {"url", "host"},
		"```\nGET / HTTP/1.1\nHost: {{host}}\n```":             {"host"},
		"{{{host}}}": {"host"},
		"{{7*7}} {{ host }} {{Host}} {{config}} {{host} {host}}": nil,
		"": nil,
	} {
		if got := Unfilled(in); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
