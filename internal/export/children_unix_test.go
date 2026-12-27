//go:build unix

package export

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// An export that is over its time limit leaves nothing running: pandoc starts
// xelatex, and a script starts what it likes.
func TestExportTimeoutKillsChildren(t *testing.T) {
	const child = "sleep 30 &\necho $! > "
	pids := t.TempDir()
	pb, _ := fakePandoc(t, child+filepath.Join(pids, "pandoc")+"\nwait\n")
	r, edir := runner(t, pb)
	writeFile(t, edir, "bg.sh", "#!/bin/sh\n"+child+filepath.Join(pids, "script")+"\nwait\n", 0o755)
	for _, ex := range []Exporter{{ID: "p", Type: "pandoc", Format: "pdf"}, {ID: "s", Type: "script", Script: "bg.sh", Extension: "txt"}} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		_, err := r.Run(ctx, ex, input(t))
		cancel()
		if err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("%s: %v", ex.Type, err)
		}
		childEnds(t, filepath.Join(pids, ex.Type))
	}
}

// Neither does one that ended by itself, and its file is delivered.
func TestExportEndKillsChildren(t *testing.T) {
	pid := filepath.Join(t.TempDir(), "pid")
	r, edir := runner(t, "")
	writeFile(t, edir, "bg.sh", "#!/bin/sh\ncat >/dev/null\nsleep 30 >/dev/null 2>&1 &\necho $! > "+pid+"\necho made\n", 0o755)
	res, err := r.Run(t.Context(), Exporter{ID: "s", Type: "script", Script: "bg.sh", Extension: "txt"}, input(t))
	if err != nil || string(res.Data) != "made\n" {
		t.Fatalf("%q %v", res.Data, err)
	}
	childEnds(t, pid)
}

// childEnds waits for the end of the process whose number is in the file p.
func childEnds(t *testing.T, p string) {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(2 * time.Second); syscall.Kill(pid, 0) == nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			syscall.Kill(pid, syscall.SIGKILL)
			t.Errorf("%s: the child still runs", filepath.Base(p))
			return
		}
	}
}
