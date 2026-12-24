package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// The codes of the second factor: time-based ones from an app (RFC 6238 with
// what every app takes: SHA-1, 6 digits, 30 seconds) and recovery codes.

// totpStep is the length of one code in seconds.
const totpStep = 30

// RecoveryCodes is how many recovery codes an account gets at a time.
const RecoveryCodes = 10

var (
	secretEnc = base32.StdEncoding.WithPadding(base32.NoPadding)
	// 32 signs, none of which looks like another (no 0, 1, l and o)
	recoveryEnc = base32.NewEncoding("abcdefghijkmnpqrstuvwxyz23456789").WithPadding(base32.NoPadding)
)

// NewSecret returns 20 random bytes as base32 without padding: the key an
// app and the server share.
func NewSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return secretEnc.EncodeToString(b), nil
}

// CodeAt is the code an app with secret shows at t.
func CodeAt(secret string, t time.Time) (string, error) { return codeAt(secret, t.Unix()/totpStep) }

// codeAt is the 6-digit code of secret in step.
func codeAt(secret string, step int64) (string, error) {
	key, err := secretEnc.DecodeString(secret)
	if err != nil {
		return "", err
	}
	m := hmac.New(sha1.New, key)
	binary.Write(m, binary.BigEndian, step)
	sum := m.Sum(nil)
	// RFC 4226, 5.3: four bytes from where the last half byte points
	off := sum[len(sum)-1] & 0xf
	n := binary.BigEndian.Uint32(sum[off:]) & 0x7fffffff
	return fmt.Sprintf("%06d", n%1_000_000), nil
}

// matchStep returns the step whose code is code: the one of now, the one
// before or the one after, and later than last (a code is good once). All
// three are compared, whatever the first says.
func matchStep(secret, code string, now time.Time, last int64) (int64, bool) {
	cur := now.Unix() / totpStep
	found, ok := int64(0), false
	for step := cur + 1; step >= cur-1; step-- { // the earliest wins
		want, err := codeAt(secret, step)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 && step > last {
			found, ok = step, true
		}
	}
	return found, ok
}

// KeyURI is what an app reads from the picture of the key.
func KeyURI(secret, username string) string {
	return "otpauth://totp/YARS:" + url.PathEscape(username) + "?secret=" + secret + "&issuer=YARS&algorithm=SHA1&digits=6&period=30"
}

// newRecoveryCodes returns ten codes like "abcd-efgh-jkmn-pqrs".
func newRecoveryCodes() ([]string, error) {
	var out []string
	for range RecoveryCodes {
		b := make([]byte, 10)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		c := recoveryEnc.EncodeToString(b)
		out = append(out, c[:4]+"-"+c[4:8]+"-"+c[8:12]+"-"+c[12:])
	}
	return out, nil
}

// recoveryHash is how a recovery code is stored: hashSecret of the account's
// name and the code without dashes, spaces and upper case.
func recoveryHash(username, code string) string {
	code = strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(code))
	return hashSecret("recovery\n" + username + "\n" + code)
}
