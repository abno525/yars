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
		b, err := os.ReadFile(filepath.Join(pids, ex.Type))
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
				t.Errorf("%s: its child still runs after the time limit", ex.Type)
				break
			}
		}
	}
}
