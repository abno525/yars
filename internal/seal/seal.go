// Package seal encrypts a stream to public keys, and opens it with one of
// the secret keys. The format is that of age (age-encryption.org), so the
// age program opens such a file too.
//
// New keys are of age's post-quantum kind (age1pq1…): age advises against
// its older ones (age1…, X25519) for new files, since a file kept for years
// may be read by a later quantum computer. A file made for an older key is
// still opened with it.
package seal

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"filippo.io/age"
)

// None of these errors holds the text that was given: it may be a secret key.
var (
	ErrNotPublic   = errors.New("not an age public key")
	ErrOldKind     = errors.New("not a post-quantum key")  // a public key of age's older kind
	ErrSecret      = errors.New("a secret key")            // given where a public key belongs
	ErrNotSecret   = errors.New("not a secret backup key") // a line of a key file
	ErrNoSecret    = errors.New("holds no backup key")     // a key file without a key
	ErrKeyFileSize = errors.New("larger than 64 KB")       // a key file over MaxKeyFile
	ErrNoMatch     = errors.New("no key opens it")
	ErrDamaged     = errors.New("cut short or changed")
)

// MaxKeyFile is the most a key file may hold.
const MaxKeyFile = 64 << 10

// maxPublic is more than a public key has (1959 characters).
const maxPublic = 4 << 10

const (
	oldPublicStart = "age1" // and no other "1": it ends the name of the kind
	oldPublicLen   = 62
	secretStart    = "AGE-SECRET-KEY-"
)

// Recipient is a public key: files are encrypted to it.
type Recipient struct {
	key  age.Recipient
	text string
}

// ParseRecipient reads a public key; spaces around it do not matter.
func ParseRecipient(s string) (Recipient, error) {
	if strings.Contains(strings.ToUpper(s), secretStart) {
		return Recipient{}, ErrSecret
	}
	if s = strings.TrimSpace(s); len(s) > maxPublic {
		return Recipient{}, ErrNotPublic
	}
	if rest, ok := strings.CutPrefix(s, oldPublicStart); ok && len(s) == oldPublicLen && !strings.Contains(rest, "1") {
		return Recipient{}, ErrOldKind
	}
	k, err := age.ParseHybridRecipient(s)
	if err != nil {
		return Recipient{}, ErrNotPublic // age's own error quotes s
	}
	return Recipient{k, k.String()}, nil
}

// String is the one spelling of the key ("" for none).
func (r Recipient) String() string { return r.text }

// Short is the key's first and last characters, for a list or a log line: a
// whole key has 1959. Both ends differ from key to key.
func (r Recipient) Short() string {
	const start, end = 19, 12 // the first 7 are the kind's
	if len(r.text) <= start+end {
		return r.text
	}
	return r.text[:start] + "…" + r.text[len(r.text)-end:]
}

// Identity is a backup key with its secret part: it opens what is encrypted
// to its Recipient. Printing or logging one shows nothing of it.
type Identity struct {
	key    age.Identity
	secret func() string
	public Recipient
}

// NewIdentity makes a new key.
func NewIdentity() (Identity, error) {
	k, err := age.GenerateHybridIdentity()
	if err != nil {
		return Identity{}, err
	}
	return hybrid(k), nil
}

func hybrid(k *age.HybridIdentity) Identity {
	r := k.Recipient()
	return Identity{k, k.String, Recipient{r, r.String()}}
}

// ParseIdentities reads a key file, of yars keygen or of age-keygen: a secret
// key a line, blank lines and lines that begin with # left out.
func ParseIdentities(r io.Reader) ([]Identity, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxKeyFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxKeyFile {
		return nil, ErrKeyFileSize
	}
	var ids []Identity
	for i, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		id, ok := parseIdentity(l)
		if !ok {
			return nil, fmt.Errorf("line %d: %w", i+1, ErrNotSecret)
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil, ErrNoSecret
	}
	return ids, nil
}

// parseIdentity reads a secret key of either kind.
func parseIdentity(s string) (Identity, bool) {
	if k, err := age.ParseHybridIdentity(s); err == nil {
		return hybrid(k), true
	}
	k, err := age.ParseX25519Identity(s)
	if err != nil {
		return Identity{}, false
	}
	r := k.Recipient()
	return Identity{k, k.String, Recipient{r, r.String()}}, true
}

// Recipient is the public key of i.
func (i Identity) Recipient() Recipient { return i.public }

// Secret is the secret key as text, for the key file alone.
func (i Identity) Secret() string { return i.secret() }

const hidden = "backup key (secret)"

func (i Identity) String() string       { return hidden }
func (i Identity) LogValue() slog.Value { return slog.StringValue(hidden) }

// Format shows the same for every verb: %#v, %x and %d too.
func (i Identity) Format(f fmt.State, _ rune) { io.WriteString(f, hidden) }

// intro is the first line of an encrypted file.
const intro = "age-encryption.org/v1\n"

// HeadLen is how many bytes IsSealed needs to tell.
const HeadLen = len(intro)

// IsSealed reports whether a file begins as an encrypted one. head is its
// first bytes, at least HeadLen; a shorter file is none.
func IsSealed(head []byte) bool { return bytes.HasPrefix(head, []byte(intro)) }

// NewWriter encrypts to every one of to. Close writes the last piece and
// leaves w open: a file without that piece does not open. No key in to is an
// error, never a plain file.
func NewWriter(w io.Writer, to []Recipient) (io.WriteCloser, error) {
	if len(to) == 0 {
		return nil, errors.New("no key to encrypt to")
	}
	keys := make([]age.Recipient, len(to))
	for i, r := range to {
		if r.key == nil {
			return nil, ErrNotPublic
		}
		keys[i] = r.key
	}
	return age.Encrypt(w, keys...)
}

// NewReader opens r with the first of the keys that fits. ErrNoMatch comes
// from here, before any data. A read gives ErrDamaged for a file that is cut
// short or changed, at the latest at its end: what was read before is good
// only when the reader ends with io.EOF. An error of r itself comes through
// as it is.
func NewReader(r io.Reader, with []Identity) (io.Reader, error) {
	if len(with) == 0 {
		return nil, ErrNoMatch
	}
	keys := make([]age.Identity, len(with))
	for i, k := range with {
		keys[i] = k.key
	}
	src := &source{r: r}
	o, err := age.Decrypt(src, keys...)
	if err != nil {
		var none *age.NoIdentityMatchError
		if src.err == nil && errors.As(err, &none) {
			return nil, ErrNoMatch
		}
		return nil, src.why()
	}
	return &opened{o, src}, nil
}

// source is the encrypted file, and keeps its own read error.
type source struct {
	r   io.Reader
	err error
}

func (s *source) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil && err != io.EOF {
		s.err = err
	}
	return n, err
}

// why is the reason a decryption failed: the file did not read, or what it
// holds is not whole.
func (s *source) why() error {
	if s.err != nil {
		return s.err
	}
	return ErrDamaged
}

// opened is the decrypted text.
type opened struct {
	r   io.Reader
	src *source
}

func (o *opened) Read(p []byte) (int, error) {
	n, err := o.r.Read(p)
	if err != nil && err != io.EOF {
		err = o.src.why()
	}
	return n, err
}
