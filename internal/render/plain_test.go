package render

import "testing"

func TestPlain(t *testing.T) {
	for _, c := range []struct {
		in            string
		text, address bool
	}{
		{"Apache 2.4.x < 2.4.62 (CVE-2024-1)", true, true},
		{"a_b.test", true, true},
		{"10.0.0.1", true, true},
		{"https://a.test/x_y?a=1&b=2", false, true},
		{"https://a.test/x.", false, true},
		{"www.a.test", false, true},
		{"See https://out.test/login now", false, false},
		{"https://a.test/x https://out.test/", false, false},
		{"Ask x@out.test", false, false},
		{"[a](https://out.test)", false, false},
		{"- item", false, false},
		{"1. item", false, false},
		{"GET a | b", false, false},
		{"https://a.test/?q=a|b", false, false},
		{"## x", false, false},
		{"", false, false},
	} {
		if text, address := Plain(c.in, false), Plain(c.in, true); text != c.text || address != c.address {
			t.Errorf("%q: %v, as an address %v", c.in, text, address)
		}
	}
}
