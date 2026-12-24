package web

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"rsc.io/qr"

	"github.com/abno525/yars/internal/store"
)

var (
	qrRe    = regexp.MustCompile(`<svg class="qr" viewBox="0 0 (\d+) (\d+)" role="img" aria-label="QR code"><path fill="#fff" d="M0 0h(\d+)v(\d+)H0z"/><path fill="#000" d="([^"]+)"/></svg>`)
	qrRunRe = regexp.MustCompile(`M(\d+) (\d+)h(\d+)v1h-(\d+)z`)
)

// samePicture fails unless b shows the QR code of text, with the white margin
// of four modules that a reader needs.
func samePicture(t *testing.T, b, text string) {
	t.Helper()
	m := qrRe.FindStringSubmatch(b)
	if m == nil {
		t.Fatalf("no QR code:\n%s", b)
	}
	want, err := qr.Encode(text, qr.M)
	if err != nil {
		t.Fatal(err)
	}
	size := strconv.Itoa(want.Size + 8)
	for _, got := range m[1:5] {
		if got != size {
			t.Fatalf("the ground is %q, want %s", m[1:5], size)
		}
	}
	if rest := qrRunRe.ReplaceAllString(m[5], ""); rest != "" {
		t.Fatalf("the path has %q", rest)
	}
	black := map[[2]int]bool{}
	for _, r := range qrRunRe.FindAllStringSubmatch(m[5], -1) {
		var n [4]int
		for i := range n {
			n[i], _ = strconv.Atoi(r[i+1])
		}
		if n[2] != n[3] {
			t.Fatalf("the run %q does not close", r[0])
		}
		for x := n[0]; x < n[0]+n[2]; x++ {
			black[[2]int{x - 4, n[1] - 4}] = true
		}
	}
	for y := -4; y < want.Size+4; y++ {
		for x := -4; x < want.Size+4; x++ {
			if black[[2]int{x, y}] != want.Black(x, y) {
				t.Fatalf("the module %d,%d is wrong", x, y)
			}
		}
	}
}

// The Set up page shows the key as a QR code too, also after a wrong code and
// where two-factor login is required.
func TestTwoFactorQR(t *testing.T) {
	e := setup(t)
	address := func(sec string) string {
		return "otpauth://totp/YARS:alice?secret=" + sec + "&issuer=YARS&algorithm=SHA1&digits=6&period=30"
	}
	for _, who := range []string{store.FactorOff, store.FactorAll} {
		e.require(t, who)
		b := e.do(t, "alice", "GET", setUpPath, nil, nil).Body.String()
		sec, setup := formKey(t, b)
		samePicture(t, b, address(sec))
		b = e.post(t, "alice", setUpPath, "setup", setup, "code", notCode(t, sec), "password", "pw").Body.String()
		samePicture(t, b, address(sec))
		if strings.Contains(b, "otpauth") {
			t.Error("the address is on the page as text")
		}
	}

	e.require(t, store.FactorOff)
	sec, setup := e.setUpPage(t, "alice")
	e.post(t, "alice", setUpPath, "setup", setup, "code", e.code(t, sec), "password", "pw")
	for _, p := range []string{"/codes", "/off"} {
		if b := e.do(t, "alice", "GET", setUpPath+p, nil, nil).Body.String(); !strings.Contains(b, "<h1>") || strings.Contains(b, "<svg class=\"qr\"") {
			t.Errorf("%s: no page, or one with a QR code", p)
		}
	}
}

// What a QR code says is in its modules only, never in the markup.
func TestQRCodeKeepsTextOutOfMarkup(t *testing.T) {
	text := "otpauth://totp/YARS:" + url.PathEscape("a b") + `"><script>x</script>`
	svg, err := qrSVG(text)
	if err != nil {
		t.Fatal(err)
	}
	samePicture(t, string(svg), text)
	if strings.Contains(string(svg), "script") || strings.Contains(string(svg), "style=") {
		t.Errorf("the markup: %s", svg)
	}
	if _, err := qrSVG(strings.Repeat("a", 5000)); err == nil {
		t.Error("a text too long for a QR code gave one")
	}
}
