package seal

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
)

// A key pair of the kind age made before its post-quantum keys: the example
// in the help of age-keygen.
const (
	classicPublic = "age1lvyvwawkr0mcnnnncaghunadrqkmuf9e6507x9y920xxpp866cnql7dp2z"
	classicSecret = "AGE-SECRET-KEY-1N9JEPW6DWJ0ZQUDX63F5A03GX8QUW7PXDE39N8UYF82VZ9PC8UFS3M7XA9"
)

func newKey(t *testing.T) Identity {
	t.Helper()
	k, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func classicKey(t *testing.T) Identity {
	t.Helper()
	ks, err := ParseIdentities(strings.NewReader(classicSecret))
	if err != nil || len(ks) != 1 {
		t.Fatalf("%d keys, %v", len(ks), err)
	}
	return ks[0]
}

// sealed is data encrypted to the keys.
func sealed(t *testing.T, data []byte, to ...Identity) []byte {
	t.Helper()
	var rs []Recipient
	for _, k := range to {
		rs = append(rs, k.Recipient())
	}
	var b bytes.Buffer
	w, err := NewWriter(&b, rs)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// open reads all of r with the keys.
func open(r io.Reader, with ...Identity) ([]byte, error) {
	o, err := NewReader(r, with)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(o)
}

// pattern is n bytes that differ from piece to piece.
func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i>>16)
	}
	return b
}

const piece = 64 << 10 // the format's

func TestSealRoundTrip(t *testing.T) {
	a, b, c := newKey(t), newKey(t), newKey(t)
	for _, n := range []int{0, 1, piece - 1, piece, piece + 1, 1 << 20} {
		data := pattern(n)
		for _, to := range [][]Identity{{a}, {a, b, c}, {classicKey(t)}} {
			f := sealed(t, data, to...)
			if n > 100 && bytes.Contains(f, data[:100]) {
				t.Errorf("%d bytes: the text is in the file", n)
			}
			for i, k := range to {
				if got, err := open(bytes.NewReader(f), k); err != nil || !bytes.Equal(got, data) {
					t.Errorf("%d bytes to %d keys, opened with key %d: %d bytes, %v", n, len(to), i+1, len(got), err)
				}
			}
		}
	}
	// a key file with keys of others before the right one, of both kinds
	for _, right := range []Identity{b, classicKey(t)} {
		if got, err := open(bytes.NewReader(sealed(t, []byte("x"), right)), a, c, right); err != nil || string(got) != "x" {
			t.Errorf("with the right key last: %q %v", got, err)
		}
	}
}

// A file cut at any place is an error, never a clean end.
func TestSealCut(t *testing.T) {
	k := newKey(t)
	f := sealed(t, pattern(3*piece), k)
	head := len(f) - 3*(piece+16)
	cuts := []int{len(f) - 1}
	for i := range min(head+100, len(f)) { // the header, the nonce, the first bytes
		cuts = append(cuts, i)
	}
	for i := range 3 {
		at := head + i*(piece+16)
		cuts = append(cuts, at-1, at, at+1, at+16)
	}
	for _, n := range cuts {
		if _, err := open(bytes.NewReader(f[:n]), k); !errors.Is(err, ErrDamaged) {
			t.Fatalf("cut after %d of %d bytes: %v", n, len(f), err)
		}
	}
}

// failing gives the bytes and then an error of its own.
type failing struct {
	r   io.Reader
	err error
}

func (f failing) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if err == io.EOF {
		err = f.err
	}
	return n, err
}

// A disk that does not read is said as that, not as a damaged file.
func TestSealSourceFails(t *testing.T) {
	k := newKey(t)
	f := sealed(t, pattern(2*piece), k)
	disk := errors.New("input/output error")
	for _, n := range []int{0, 10, 300, 2500, piece, piece + 5000, len(f)} {
		_, err := open(failing{bytes.NewReader(f[:n]), disk}, k)
		if !errors.Is(err, disk) || errors.Is(err, ErrDamaged) {
			t.Errorf("after %d bytes: %v", n, err)
		}
	}
}

func TestSealChanged(t *testing.T) {
	k := newKey(t)
	f := sealed(t, pattern(2*piece), k)
	head := len(f) - 2*(piece+16)
	for i := range head { // each byte of the header and the nonce
		g := bytes.Clone(f)
		g[i] ^= 1
		// a changed key part can read as a file for another key
		if _, err := open(bytes.NewReader(g), k); !errors.Is(err, ErrDamaged) && !errors.Is(err, ErrNoMatch) {
			t.Fatalf("byte %d of the header changed: %v", i, err)
		}
	}
	for _, i := range []int{head, head + piece, len(f) - piece, len(f) - 1} {
		g := bytes.Clone(f)
		g[i] ^= 1
		if _, err := open(bytes.NewReader(g), k); !errors.Is(err, ErrDamaged) {
			t.Errorf("byte %d changed: %v", i, err)
		}
	}
	if _, err := open(bytes.NewReader(append(bytes.Clone(f), 0)), k); !errors.Is(err, ErrDamaged) {
		t.Errorf("a byte at the end: %v", err)
	}
}

func TestSealNoClose(t *testing.T) {
	k := newKey(t)
	for _, n := range []int{0, 10, piece, 2 * piece} {
		var b bytes.Buffer
		w, err := NewWriter(&b, []Recipient{k.Recipient()})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(pattern(n)); err != nil {
			t.Fatal(err)
		}
		if _, err := open(&b, k); !errors.Is(err, ErrDamaged) {
			t.Errorf("%d bytes without Close: %v", n, err)
		}
	}
}

func TestSealWrongKey(t *testing.T) {
	f := sealed(t, []byte("x"), newKey(t), newKey(t))
	for name, with := range map[string][]Identity{"none": nil, "another": {newKey(t)}, "the older kind": {classicKey(t)}, "two": {newKey(t), classicKey(t)}} {
		if r, err := NewReader(bytes.NewReader(f), with); r != nil || !errors.Is(err, ErrNoMatch) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := NewReader(bytes.NewReader(sealed(t, []byte("x"), classicKey(t))), []Identity{newKey(t)}); !errors.Is(err, ErrNoMatch) {
		t.Errorf("a file of the older kind: %v", err)
	}
}

// Without a key nothing is written: never a plain file.
func TestSealNoRecipients(t *testing.T) {
	for _, to := range [][]Recipient{nil, {{}}} {
		var b bytes.Buffer
		if w, err := NewWriter(&b, to); err == nil || w != nil || b.Len() != 0 {
			t.Errorf("%d keys: %v, %d bytes written", len(to), err, b.Len())
		}
	}
}

func TestParseRecipient(t *testing.T) {
	k := newKey(t)
	pub := k.Recipient().String()
	if !strings.HasPrefix(pub, "age1pq1") {
		t.Errorf("a public key begins %.10s", pub)
	}
	for _, s := range []string{pub, "  " + pub + "\r\n", "\t" + pub} {
		r, err := ParseRecipient(s)
		if err != nil || r.String() != pub {
			t.Errorf("%.10q: %v", s, err)
		}
	}
	const ssh = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ4xQGQCOjHhSbZyqJ6IxwPBcgrMsPmzTgYFqtNcLlzB me@host"
	for name, c := range map[string]struct {
		in   string
		want error
	}{
		"empty":                 {"", ErrNotPublic},
		"a word":                {"marker-of-the-input", ErrNotPublic},
		"an SSH key":            {ssh, ErrNotPublic},
		"a line break in it":    {pub[:50] + "\n" + pub[50:], ErrNotPublic},
		"two keys":              {pub + "\n" + pub, ErrNotPublic},
		"a letter wrong":        {pub[:60] + swap(pub[60]) + pub[61:], ErrNotPublic},
		"cut":                   {pub[:len(pub)-1], ErrNotPublic},
		"upper case":            {strings.ToUpper(pub), ErrNotPublic},
		"1 MB":                  {"age1pq1" + strings.Repeat("q", 1<<20), ErrNotPublic},
		"a secret key":          {k.Secret(), ErrSecret},
		"in lower case":         {strings.ToLower(k.Secret()), ErrSecret},
		"a whole key file":      {"# public key: " + pub + "\n" + k.Secret() + "\n", ErrSecret},
		"a secret key, older":   {classicSecret, ErrSecret},
		"half a secret key":     {classicSecret[:40], ErrSecret},
		"a public key, older":   {classicPublic, ErrOldKind},
		"older, a letter wrong": {classicPublic[:20] + swap(classicPublic[20]) + classicPublic[21:], ErrOldKind},
	} {
		r, err := ParseRecipient(c.in)
		if err != c.want { // the very error: it holds nothing of the input
			t.Errorf("%s: %.200v", name, err)
		}
		if r.String() != "" {
			t.Errorf("%s: a key all the same", name)
		}
	}
}

// The short form is enough of both ends to tell a key from another in a list
// and to find it in a key file.
func TestRecipientShort(t *testing.T) {
	r, other := newKey(t).Recipient(), newKey(t).Recipient()
	start, end, ok := strings.Cut(r.Short(), "…")
	if !ok || len(start) != 19 || len(end) != 12 || !strings.HasPrefix(r.String(), start) || !strings.HasSuffix(r.String(), end) {
		t.Errorf("short form %s", r.Short())
	}
	if r.Short() == other.Short() || strings.HasPrefix(other.String(), start) || strings.HasSuffix(other.String(), end) {
		t.Errorf("two keys look alike: %s, %s", r.Short(), other.Short())
	}
	if s := (Recipient{}).Short(); s != "" {
		t.Errorf("no key: %q", s)
	}
}

// swap is another letter of the keys' alphabet.
func swap(c byte) string {
	if c == 'q' {
		return "p"
	}
	return "q"
}

func TestParseIdentities(t *testing.T) {
	a, b := newKey(t), newKey(t)
	pub := a.Recipient().String()
	for name, c := range map[string]struct {
		in   string
		want []Identity
	}{
		"a file of age-keygen": {"# created: 2026-11-11T12:15:17+01:00\n# public key: " + pub + "\n" + a.Secret() + "\n", []Identity{a}},
		"two keys, blanks":     {"\n" + a.Secret() + "\n\n  # b\n " + b.Secret(), []Identity{a, b}},
		"CRLF":                 {"# x\r\n\r\n" + a.Secret() + "\r\n" + b.Secret() + "\r\n", []Identity{a, b}},
		"both kinds":           {classicSecret + "\n" + a.Secret() + "\n", []Identity{classicKey(t), a}},
	} {
		got, err := ParseIdentities(strings.NewReader(c.in))
		if err != nil || len(got) != len(c.want) {
			t.Errorf("%s: %d keys, %v", name, len(got), err)
			continue
		}
		for i := range got {
			if got[i].Secret() != c.want[i].Secret() || got[i].Recipient().String() != c.want[i].Recipient().String() {
				t.Errorf("%s: key %d is another one", name, i+1)
			}
		}
	}
	if s := classicKey(t); s.Secret() != classicSecret || s.Recipient().String() != classicPublic {
		t.Error("a key of the older kind is not read as itself")
	}

	broken := a.Secret()[:60] + strings.ToUpper(swap(a.Secret()[60]|0x20)) + a.Secret()[61:]
	for name, c := range map[string]struct {
		in, text string
		want     error
	}{
		"empty":               {"", "holds no backup key", ErrNoSecret},
		"comments":            {"# x\n\n", "holds no backup key", ErrNoSecret},
		"too large":           {strings.Repeat("#\n", MaxKeyFile/2) + "#", "larger than 64 KB", ErrKeyFileSize},
		"a public key":        {"# x\n" + pub + "\n", "line 2: not a secret backup key", ErrNotSecret},
		"a key and something": {a.Secret() + "\nmarker-of-the-input\n", "line 2: not a secret backup key", ErrNotSecret},
		"a letter wrong":      {broken, "line 1: not a secret backup key", ErrNotSecret},
		"in lower case":       {strings.ToLower(a.Secret()), "line 1: not a secret backup key", ErrNotSecret},
	} {
		got, err := ParseIdentities(strings.NewReader(c.in))
		if !errors.Is(err, c.want) || err.Error() != c.text || got != nil {
			t.Errorf("%s: %d keys, %v", name, len(got), err)
		}
	}
	// as large as it may be
	full := a.Secret() + "\n"
	full += strings.Repeat("#", MaxKeyFile-len(full))
	if got, err := ParseIdentities(strings.NewReader(full)); err != nil || len(got) != 1 {
		t.Errorf("a file of the largest size: %d keys, %v", len(got), err)
	}
	disk := errors.New("input/output error")
	if _, err := ParseIdentities(failing{strings.NewReader(a.Secret()), disk}); !errors.Is(err, disk) {
		t.Errorf("a disk that does not read: %v", err)
	}
}

func TestIdentityDoesNotPrint(t *testing.T) {
	for _, k := range []Identity{newKey(t), classicKey(t)} {
		var b bytes.Buffer
		type in struct{ K Identity }
		for _, v := range []any{k, &k, []Identity{k}, in{k}, struct{ k Identity }{k}} {
			for _, f := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
				fmt.Fprintf(&b, f+"\n", v)
			}
		}
		for _, h := range []slog.Handler{slog.NewTextHandler(&b, nil), slog.NewJSONHandler(&b, nil)} {
			slog.New(h).Info("x", "key", k, "keys", []Identity{k}, "in", in{k})
		}
		secret := strings.TrimPrefix(strings.TrimPrefix(k.Secret(), "AGE-SECRET-KEY-"), "PQ-")
		out := strings.ToUpper(b.String())
		for i := 0; i+8 <= len(secret); i++ {
			if strings.Contains(out, secret[i:i+8]) {
				t.Fatalf("a part of the secret is printed:\n%s", b.String())
			}
		}
		if strings.Contains(out, "AGE-SECRET-KEY") || !strings.Contains(b.String(), "backup key (secret)") {
			t.Errorf("printed:\n%s", b.String())
		}
	}
}

func TestIsSealed(t *testing.T) {
	f := sealed(t, []byte("x"), newKey(t))
	for name, c := range map[string]struct {
		head []byte
		want bool
	}{
		"a sealed file":        {f, true},
		"its first bytes":      {f[:HeadLen], true},
		"one byte less":        {f[:HeadLen-1], false},
		"a ZIP":                {[]byte("PK\x03\x04" + strings.Repeat("x", 100)), false},
		"empty":                {nil, false},
		"another version":      {[]byte("age-encryption.org/v2\n" + strings.Repeat("x", 100)), false},
		"armoured, as age -a":  {[]byte("-----BEGIN AGE ENCRYPTED FILE-----\n"), false},
		"the name as the text": {[]byte("age-encryption.org/v1 is a format"), false},
	} {
		if got := IsSealed(c.head); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
