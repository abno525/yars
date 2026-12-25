package db

import (
	"errors"
	"maps"
	"slices"
	"testing"
)

const threeRows = "SELECT column1 FROM (VALUES (1), (2), (3))"

// The readers of rows: what they return for rows, for none, for a query that
// fails and for a row that does not fit.
func TestReadRows(t *testing.T) {
	d := openTest(t)
	if l, err := values[int](d, threeRows+" WHERE column1 > ?", 1); err != nil || !slices.Equal(l, []int{2, 3}) {
		t.Errorf("values %v %v", l, err)
	}
	if l, err := values[int](d, threeRows+" WHERE column1 > 3"); err != nil || l != nil {
		t.Errorf("values of no row %v %v", l, err)
	}
	if m, err := set[int](d, threeRows); err != nil || !maps.Equal(m, map[int]bool{1: true, 2: true, 3: true}) {
		t.Errorf("set %v %v", m, err)
	}
	if m, err := pairs[string, int](d, "SELECT column1, column2 FROM (VALUES ('a', 1), ('b', 2))"); err != nil || !maps.Equal(m, map[string]int{"a": 1, "b": 2}) {
		t.Errorf("pairs %v %v", m, err)
	}
	// callers write into the maps they get
	if m, err := set[int](d, threeRows+" WHERE 0"); err != nil || m == nil {
		t.Errorf("set of no row %v %v", m, err)
	}
	if m, err := pairs[int, int](d, "SELECT 1, 2 WHERE 0"); err != nil || m == nil {
		t.Errorf("pairs of no row %v %v", m, err)
	}
	for _, q := range []string{"SELECT nothing FROM nowhere", "SELECT column1 FROM (VALUES (1), ('x'))"} {
		if l, err := values[int](d, q); err == nil || l != nil {
			t.Errorf("%s: values %v %v", q, l, err)
		}
		if m, err := set[int](d, q); err == nil || m != nil {
			t.Errorf("%s: set %v %v", q, m, err)
		}
	}
	if m, err := pairs[int, int](d, "SELECT column1, column2 FROM (VALUES (1, 1), (2, 'x'))"); err == nil || m != nil {
		t.Errorf("pairs that do not fit %v %v", m, err)
	}
	stop, n := errors.New("stop"), 0
	if err := each(d, func(scanner) error { n++; return stop }, threeRows); err != stop || n != 1 {
		t.Errorf("each stops at %d with %v", n, err)
	}
}

// The rows are closed when a reader returns, also after an error: the next
// statement of the transaction runs.
func TestReadRowsCloses(t *testing.T) {
	d := openTest(t)
	if err := d.Tx(func(tx *Tx) error {
		if err := each(tx, func(scanner) error { return errors.New("stop") }, threeRows); err == nil {
			t.Error("no error")
		}
		if _, err := values[int](tx, threeRows); err != nil {
			return err
		}
		_, err := tx.Exec("INSERT INTO server_settings(key, value) VALUES ('t', '1')")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n := d.Stats().InUse; n != 0 {
		t.Errorf("%d connections in use", n)
	}
}
