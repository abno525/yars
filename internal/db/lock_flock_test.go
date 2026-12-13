//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package db

import (
	"database/sql"
	"fmt"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// Two processes that open a database of an older schema at once: the second
// waits for the first, finds the schema current and leaves the copy as it is.
func TestMigrateOneAtATime(t *testing.T) {
	d, p := open(t)
	d.Close()
	var runs atomic.Int32
	started := make(chan struct{})
	list := append(slices.Clone(migrations), migration{name: "t-slow", sql: "CREATE TABLE t_slow (x TEXT)", fn: func(*sql.Tx) error {
		if runs.Add(1) == 1 {
			close(started)
			time.Sleep(300 * time.Millisecond)
		}
		return nil
	}})
	a, b := rawDB(t, p), rawDB(t, p)
	first := make(chan error, 1)
	go func() { first <- a.migrateTo(p, list) }()
	select {
	case <-started:
	case err := <-first:
		t.Fatalf("the first one ended before its step: %v", err)
	}
	snap := fmt.Sprintf("%s.before-v%d", p, len(migrations))
	before, err := os.Stat(snap)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.migrateTo(p, list); err != nil {
		t.Errorf("the second one: %v", err)
	}
	if err := <-first; err != nil {
		t.Errorf("the first one: %v", err)
	}
	if n := runs.Load(); n != 1 {
		t.Errorf("the step ran %d times", n)
	}
	// a file that is made again can get the inode of the old one: its time too
	after, err := os.Stat(snap)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Error("the copy was made again")
	}
	if v, err := SchemaOf(snap); err != nil || v != len(migrations) {
		t.Errorf("schema of the copy %d %v, want %d", v, err, len(migrations))
	}
	if v := userVersion(t, b); v != len(list) {
		t.Errorf("user_version %d, want %d", v, len(list))
	}
}
