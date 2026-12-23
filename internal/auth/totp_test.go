package auth

import (
	"encoding/base32"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The values of RFC 6238, Appendix B (SHA-1), cut to six digits.
func TestTOTPVectors(t *testing.T) {
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	for sec, want := range map[int64]string{
		59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130",
	} {
		got, err := codeAt(secret, sec/totpStep)
		if err != nil || got != want {
			t.Errorf("at %d: %q %v, want %q", sec, got, err, want)
		}
	}
	if _, err := codeAt("not base32!", 1); err == nil {
		t.Error("a secret that is no base32 gave a code")
	}
}

// A code is good in its own step, the one before and the one after, and
// only when its step is later than the last one used.
func TestMatchStepWindow(t *testing.T) {
	secret, err := NewSecret()
	if err != nil || len(secret) != 32 {
		t.Fatalf("secret %q %v", secret, err)
	}
	now := time.Unix(1_800_000_010, 0)
	cur := now.Unix() / totpStep
	for d := int64(-2); d <= 2; d++ {
		code, err := codeAt(secret, cur+d)
		if err != nil {
			t.Fatal(err)
		}
		step, ok := matchStep(secret, code, now, 0)
		if want := d >= -1 && d <= 1; ok != want || ok && step != cur+d {
			t.Errorf("%+d steps away: %v, step %+d", d, ok, step-cur)
		}
		if _, ok := matchStep(secret, code, now, cur+d); ok {
			t.Errorf("%+d steps away: good a second time", d)
		}
	}
	good, _ := codeAt(secret, cur)
	for _, bad := range []string{"", good[:5], good + "0", "abcdef", "      "} {
		if _, ok := matchStep(secret, bad, now, 0); ok {
			t.Errorf("%q is taken", bad)
		}
	}
}

// Ten recovery codes, all different; however one is typed it has one hash,
// and with another account's name another.
func TestRecoveryCodeForms(t *testing.T) {
	codes, err := newRecoveryCodes()
	if err != nil || len(codes) != RecoveryCodes {
		t.Fatalf("%d codes, %v", len(codes), err)
	}
	form := regexp.MustCompile(`^[a-km-np-z2-9]{4}(-[a-km-np-z2-9]{4}){3}$`)
	seen := map[string]bool{}
	for _, c := range codes {
		if !form.MatchString(c) || seen[c] {
			t.Errorf("code %q: its form, or there twice", c)
		}
		seen[c] = true
	}
	c := codes[0]
	want := recoveryHash("alice", c)
	for _, typed := range []string{strings.ToUpper(c), strings.ReplaceAll(c, "-", ""), " " + strings.ToUpper(strings.ReplaceAll(c, "-", " ")) + " "} {
		if recoveryHash("alice", typed) != want {
			t.Errorf("%q has another hash than %q", typed, c)
		}
	}
	if recoveryHash("bob", c) == want || recoveryHash("alice", codes[1]) == want {
		t.Error("one hash for two accounts or two codes")
	}
}

// The address an app reads: the issuer, the account and the key.
func TestKeyURI(t *testing.T) {
	u, err := url.Parse(keyURI("ABC234", "a b/c"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/YARS:a b/c" || u.EscapedPath() != "/YARS:a%20b%2Fc" ||
		q.Get("secret") != "ABC234" || q.Get("issuer") != "YARS" || q.Get("algorithm") != "SHA1" || q.Get("digits") != "6" || q.Get("period") != "30" {
		t.Errorf("address %s", u)
	}
}
