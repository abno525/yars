// Package program holds what running a program that is not YARS's own takes:
// the scripts of the rules and exporters folders, and pandoc.
package program

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Command is a program that ends with ctx, and all it started with it; run it
// with Run. Its pipes are closed wait after that. A Ctrl-C in a terminal does not reach it, as
// it is in a process group of its own: a command of yars that runs one has to
// end ctx then.
func Command(ctx context.Context, wait time.Duration, path string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.WaitDelay = wait
	ownGroup(cmd)
	return cmd
}

// Run runs a program of Command to its end. What it started and left running
// ends with it then, too: nobody waits for it, and each run could leave more.
func Run(cmd *exec.Cmd) error {
	err := cmd.Run()
	if cmd.Process != nil {
		endGroup(cmd)
	}
	return err
}

// ErrOutside is the error of Inside for a path that leaves the folder.
var ErrOutside = errors.New("outside the folder")

// Inside is the file rel of the folder dir with every link resolved. One that
// is not in dir then is ErrOutside.
func Inside(dir, rel string) (string, error) {
	if filepath.IsAbs(rel) {
		return "", ErrOutside
	}
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}
	p, err := filepath.EvalSymlinks(filepath.Join(dir, rel))
	if err != nil {
		if leaves(dir, filepath.Join(dir, rel)) {
			return "", ErrOutside
		}
		return "", err
	}
	if leaves(dir, p) {
		return "", ErrOutside
	}
	return p, nil
}

func leaves(dir, p string) bool {
	rel, err := filepath.Rel(dir, p)
	return err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// Output keeps up to Max bytes of what a program writes and then fails, so a
// runaway one cannot use up the server's memory. The buffer is not embedded:
// io.Copy would write to it by its ReadFrom, past Write.
type Output struct {
	Max  int
	Over bool // there was more
	buf  bytes.Buffer
}

func (o *Output) Write(p []byte) (int, error) {
	if o.buf.Len()+len(p) > o.Max {
		o.Over = true
		return 0, errors.New("output too large")
	}
	return o.buf.Write(p)
}

func (o *Output) String() string { return o.buf.String() }
func (o *Output) Bytes() []byte  { return o.buf.Bytes() }
