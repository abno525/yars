package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/abno525/yars/internal/seal"
)

// keyFile makes a backup key with yars keygen; it returns the file and the
// key.
func keyFile(t *testing.T) (string, seal.Identity) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "backup-key.txt")
	if err := cmdKeygen([]string{"--out", p}, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := seal.ParseIdentities(bytes.NewReader(b))
	if err != nil || len(ks) != 1 {
		t.Fatalf("%d keys, %v", len(ks), err)
	}
	return p, ks[0]
}

// yars keygen writes the key for its owner alone and prints the public key,
// alone on stdout. It needs no data folder and makes none.
func TestKeygen(t *testing.T) {
	keepUmask(t)
	dir := t.TempDir()
	t.Chdir(dir)
	seen := map[string]bool{}
	for _, name := range []string{"a.txt", "b.txt"} {
		var out, errOut bytes.Buffer
		if code := run([]string{"keygen", "--out", name}, strings.NewReader(""), &out, &errOut); code != 0 {
			t.Fatalf("exit %d: %s", code, errOut.String())
		}
		if fi, err := os.Stat(name); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v, want 0600", name, fi, err)
		}
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		ks, err := seal.ParseIdentities(bytes.NewReader(b))
		if err != nil || len(ks) != 1 {
			t.Fatalf("%s: %d keys, %v", name, len(ks), err)
		}
		pub, secret := ks[0].Recipient().String(), ks[0].Secret()
		if out.String() != pub+"\n" {
			t.Errorf("stdout %q, want the public key", out.String())
		}
		if want := "wrote " + name + "; keep it off the server, with a second copy: without it the backups cannot be opened\n"; errOut.String() != want {
			t.Errorf("stderr %q, want %q", errOut.String(), want)
		}
		if want := "# YARS backup key. Keep this file off the server.\n" +
			"# Without it the backups encrypted to it cannot be opened, by anyone.\n" +
			"# public key: " + pub + "\n" + secret + "\n"; string(b) != want {
			t.Errorf("the file:\n%s", b)
		}
		if strings.Contains(strings.ToUpper(out.String()+errOut.String()), "AGE-SECRET-KEY") {
			t.Error("the secret key is printed")
		}
		seen[secret] = true
	}
	if len(seen) != 2 {
		t.Error("two runs gave the same key")
	}
	if ns := names(t, dir); ns != "a.txt,b.txt" {
		t.Errorf("written: %s", ns)
	}
}

// A key file that is there may be the only one that opens a backup.
func TestKeygenKeepsExistingFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "backup-key.txt")
	if err := os.WriteFile(p, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	err := cmdKeygen([]string{"--out", p}, &out, &errOut)
	if err == nil || err.Error() != p+" exists already" || out.Len() != 0 || errOut.Len() != 0 {
		t.Fatalf("err %v, stdout %q, stderr %q", err, out.String(), errOut.String())
	}
	if b, _ := os.ReadFile(p); string(b) != "mine" {
		t.Fatal("the file was overwritten")
	}
}

// fullDisk fails every write.
type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, syscall.ENOSPC }

// A public key that could not be printed is an error that says where it is
// too. The key file is whole and stays.
func TestKeygenPublicKeyNotPrinted(t *testing.T) {
	p := filepath.Join(t.TempDir(), "backup-key.txt")
	var errOut bytes.Buffer
	err := cmdKeygen([]string{"--out", p}, fullDisk{}, &errOut)
	want := "wrote " + p + ", but not the public key: no space left on device; copy it from the line \"# public key:\" of that file"
	if err == nil || err.Error() != want || errOut.Len() != 0 {
		t.Fatalf("err %v, stderr %q, want %s", err, errOut.String(), want)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := seal.ParseIdentities(bytes.NewReader(b))
	if err != nil || len(ks) != 1 || !strings.Contains(string(b), "\n# public key: "+ks[0].Recipient().String()+"\n") {
		t.Fatalf("%d keys, %v, the file:\n%s", len(ks), err, b)
	}
}

func TestKeygenUsage(t *testing.T) {
	unchanged := nowhere(t)
	for _, args := range [][]string{nil, {"--out", ""}, {"key.txt"}, {"--out", "key.txt", "more"}} {
		if err := cmdKeygen(args, &bytes.Buffer{}, &bytes.Buffer{}); err == nil || err.Error() != "usage: yars keygen --out <file>" {
			t.Errorf("%v: err %v", args, err)
		}
	}
	unchanged()
}
