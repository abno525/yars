package cvss

import "testing"

func TestText(t *testing.T) {
	const v = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	if score, vector := Text(v); score != "9.8" || vector != v {
		t.Errorf("%q %q", score, vector)
	}
	for _, bad := range []string{"", "CVSS:3.1/AV:N", "none"} {
		if score, vector := Text(bad); score != "" || vector != "" {
			t.Errorf("%q: %q %q", bad, score, vector)
		}
	}
}
