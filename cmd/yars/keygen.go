package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/abno525/yars/internal/seal"
)

// cmdKeygen makes a backup key: yars keygen --out backup-key.txt. It is for a
// person's own machine and needs no data folder. The file holds the secret
// key; the public one, for the server, is alone on out.
func cmdKeygen(args []string, out, errOut io.Writer) error {
	f := flag.NewFlagSet("keygen", flag.ContinueOnError)
	to := f.String("out", "", "the key file to write (must not exist)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *to == "" || f.NArg() != 0 {
		return errors.New("usage: yars keygen --out <file>")
	}
	k, err := seal.NewIdentity()
	if err != nil {
		return err
	}
	fh, err := os.OpenFile(*to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if os.IsExist(err) {
		return fmt.Errorf("%s exists already", *to)
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(fh, "# YARS backup key. Keep this file off the server.\n"+
		"# Without it the backups encrypted to it cannot be opened, by anyone.\n"+
		"# public key: %s\n%s\n", k.Recipient(), k.Secret())
	if cerr := fh.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(*to)
		return err
	}
	if _, err := fmt.Fprintln(out, k.Recipient()); err != nil {
		return fmt.Errorf("wrote %s, but not the public key: %w; copy it from the line \"# public key:\" of that file", *to, err)
	}
	fmt.Fprintf(errOut, "wrote %s; keep it off the server, with a second copy: without it the backups cannot be opened\n", *to)
	return nil
}
