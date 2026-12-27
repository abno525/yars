// Package db is YARS's SQLite store for everything that is not finding
// content: accounts, API tokens, sessions, workflow state and chat.
package db

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Path is where the database lives inside a data directory (git-ignored).
func Path(dataDir string) string { return filepath.Join(dataDir, ".yars", "yars.db") }

type DB struct {
	*sql.DB
	now func() time.Time
}

// Open opens (creating if needed) the database at path and brings the schema
// up to date. The file and its WAL companions are private (0600).
func Open(path string) (*DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600); err != nil {
		return nil, err
	} else {
		f.Close()
	}
	dsn := fileURI(path) + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)" +
		"&_pragma=synchronous(NORMAL)&_pragma=cache_size(-20000)&_pragma=mmap_size(134217728)&_txlock=immediate"
	sdb, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	sdb.SetMaxOpenConns(8)
	d := &DB{DB: sdb, now: time.Now}
	if err := d.migrate(path); err != nil {
		sdb.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if _, err := os.Stat(p); err == nil {
			os.Chmod(p, 0o600)
		}
	}
	return d, nil
}

// uriEscaper escapes what a file: URI gives a meaning to: % an escape, ? the
// query, # the fragment. SQLite decodes them back, so it opens path itself.
var uriEscaper = strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23")

// fileURI is the file: URI SQLite opens path by.
func fileURI(path string) string { return "file:" + uriEscaper.Replace(path) }

// SchemaOf reads the schema version of the database file at path without
// migrating it (or creating it: a missing file is an error).
func SchemaOf(path string) (int, error) {
	if _, err := os.Stat(path); err != nil {
		return 0, err
	}
	sdb, err := sql.Open("sqlite", fileURI(path)+"?mode=ro")
	if err != nil {
		return 0, err
	}
	defer sdb.Close()
	var v int
	if err := sdb.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	return v, nil
}

// migrate brings the schema of the database at path up to date. Before it
// changes an existing database it keeps a copy as it was, at
// <path>.before-v<stored> (0600); after the migrations it keeps the two
// newest such copies and deletes the others.
func (d *DB) migrate(path string) error { return d.migrateTo(path, migrations) }

// migrateTo is migrate for the migrations of list. What ran is what the
// database recorded by name (schema_migrations); the number in PRAGMA
// user_version stays the count of them. A database from a build that kept
// no names holds the number alone: its first N migrations are recorded as
// applied, and none of them runs. One process does this at a time
// (lockMigration): a second one would spoil the copy and run the same
// migrations again.
func (d *DB) migrateTo(path string, list []migration) error {
	st, err := d.schemaAgainst(list)
	if err != nil {
		return err
	}
	if st.current() {
		return nil // nothing is written
	}
	defer lockMigration(path)()
	// another process may have migrated it while this one waited
	if st, err = d.schemaAgainst(list); err != nil {
		return err
	}
	if st.current() {
		return nil
	}
	legacy, pending, n := st.legacy, st.pending, st.applied
	if len(pending) == 0 || n == 0 {
		// nothing to keep a copy for: the schema is current, or the database is new
		return d.runMigrations(legacy, pending, n)
	}
	snap := fmt.Sprintf("%s.before-v%d", path, n)
	if err := os.Remove(snap); err != nil && !os.IsNotExist(err) {
		return err
	}
	// created private and empty first: VACUUM INTO fills an empty file and
	// would create a missing one readable by everyone while it writes
	f, err := os.OpenFile(snap, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	if err := d.Snapshot(snap); err != nil {
		os.Remove(snap)
		return fmt.Errorf("snapshot before migrating: %w", err)
	}
	if err := d.runMigrations(legacy, pending, n); err != nil {
		return err
	}
	pruneSnapshots(path, 2)
	return nil
}

// schemaState is where a database stands against a list of migrations: the
// number in PRAGMA user_version, the names it recorded, the names to record
// for a database that holds the number alone, the migrations still to run,
// and how many count as applied.
type schemaState struct {
	version int
	names   []string
	legacy  []string
	pending []migration
	applied int
}

// current reports whether there is nothing to write: every migration ran and
// is recorded by name, and the number is their count.
func (st schemaState) current() bool {
	return len(st.pending) == 0 && len(st.names) == st.applied && st.version == st.applied && st.applied > 0
}

// schemaAgainst reads where the database stands against list, writing
// nothing. Its error says why this yars cannot use the database: a schema
// newer than list, a recorded migration list does not know, a number past
// the legacy schema without names, a number the names do not match. Both
// migrateTo and SchemaCheck ask it.
func (d *DB) schemaAgainst(list []migration) (schemaState, error) {
	var st schemaState
	if err := d.QueryRow("PRAGMA user_version").Scan(&st.version); err != nil {
		return st, err
	}
	v := st.version
	if v > len(list) {
		return st, fmt.Errorf("database schema %d is newer than this yars (%d)", v, len(list))
	}
	names, err := d.appliedNames()
	if err != nil {
		return st, err
	}
	st.names = names
	known := map[string]bool{}
	for _, m := range list {
		known[m.name] = true
	}
	applied := map[string]bool{}
	for _, n := range names {
		if !known[n] {
			return st, fmt.Errorf("database has migration %q, which this yars does not know: a newer or another build wrote it", n)
		}
		applied[n] = true
	}
	switch {
	case len(names) == 0 && v > legacySchema:
		return st, fmt.Errorf("database schema %d has no record of its migrations", v)
	case len(names) == 0:
		for _, m := range list[:v] {
			st.legacy = append(st.legacy, m.name)
			applied[m.name] = true
		}
	case v > len(names):
		return st, fmt.Errorf("database schema %d, but it recorded %d migrations", v, len(names))
	}
	for _, m := range list {
		if !applied[m.name] {
			st.pending = append(st.pending, m)
		}
	}
	st.applied = len(applied)
	return st, nil
}

// SchemaCheck holds the database against this build without changing it:
// its schema number, how many migrations the next start runs, and why this
// yars would not open it (the checks a start makes before it migrates).
func (d *DB) SchemaCheck() (version, pending int, err error) {
	st, err := d.schemaAgainst(migrations)
	return st.version, len(st.pending), err
}

// OpenReadOnly opens the database at path for reading only, beside a server
// that writes it: it migrates nothing and refuses every write (the
// read-only open mode and query_only). In WAL mode a reader works on a
// snapshot and never blocks the writer; it only keeps the log from being
// checkpointed past that snapshot while it reads. When no process has the
// database open (no -wal file: the last connection to close removes it), it
// is read as an unchanging file, so no -wal or -shm file is made beside it;
// a process that opens it meanwhile can then show the reader a page half
// written (yars check reads the file's size and time before and after).
func OpenReadOnly(path string) (*DB, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	uri := fileURI(path) + "?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)"
	if _, err := os.Stat(path + "-wal"); errors.Is(err, fs.ErrNotExist) {
		uri += "&immutable=1"
	}
	sdb, err := sql.Open("sqlite", uri)
	if err != nil {
		return nil, err
	}
	sdb.SetMaxOpenConns(1)
	if err := sdb.Ping(); err != nil {
		sdb.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &DB{DB: sdb, now: time.Now}, nil
}

// appliedNames are the migrations the database recorded (none for a new
// database and for one that holds the number alone).
func (d *DB) appliedNames() ([]string, error) {
	if has, err := d.hasTable("schema_migrations"); err != nil || !has {
		return nil, err
	}
	return column(d, "SELECT name FROM schema_migrations")
}

func (d *DB) hasTable(name string) (bool, error) {
	var n int
	err := d.QueryRow("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?", name).Scan(&n)
	return n > 0, err
}

// pruneSnapshots deletes all but the keep newest <path>.before-v<N> files.
func pruneSnapshots(path string, keep int) {
	ents, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		return
	}
	prefix := filepath.Base(path) + ".before-v"
	var vs []int
	for _, e := range ents {
		n, ok := strings.CutPrefix(e.Name(), prefix)
		if !ok || e.IsDir() {
			continue
		}
		if v, err := strconv.Atoi(n); err == nil && v >= 0 {
			vs = append(vs, v)
		}
	}
	slices.Sort(vs)
	for len(vs) > keep {
		os.Remove(fmt.Sprintf("%s%d", filepath.Join(filepath.Dir(path), prefix), vs[0]))
		vs = vs[1:]
	}
}

// runMigrations records the legacy names as applied (running nothing), then
// runs each pending migration in a transaction of its own with its record.
// n is the number of migrations applied before; the number the database
// stores follows it.
func (d *DB) runMigrations(legacy []string, pending []migration, n int) error {
	step := func(begin func() (*sql.Tx, error), fn func(tx *sql.Tx) error) error {
		tx, err := begin()
		if err != nil {
			return err
		}
		if err := fn(tx); err != nil {
			tx.Rollback()
			return err
		}
		return tx.Commit()
	}
	record := func(tx *sql.Tx, name string) error {
		_, err := tx.Exec("INSERT INTO schema_migrations(name, applied) VALUES (?, ?)", name, d.stamp())
		return err
	}
	number := func(tx *sql.Tx, v int) error {
		_, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", v))
		return err
	}
	err := step(d.Begin, func(tx *sql.Tx) error {
		if _, err := tx.Exec("CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied TEXT NOT NULL) WITHOUT ROWID"); err != nil {
			return err
		}
		for _, name := range legacy {
			if err := record(tx, name); err != nil {
				return err
			}
		}
		return number(tx, n)
	})
	if err != nil {
		return err
	}
	for _, m := range pending {
		n++
		run := func(tx *sql.Tx) error {
			if m.sql != "" {
				if _, err := tx.Exec(m.sql); err != nil {
					return err
				}
			}
			if m.fn != nil {
				if err := m.fn(tx); err != nil {
					return err
				}
			}
			if err := record(tx, m.name); err != nil {
				return err
			}
			return number(tx, n)
		}
		if m.scrub {
			err = d.scrubbing(func(begin func() (*sql.Tx, error)) error { return step(begin, run) })
		} else {
			err = step(d.Begin, run)
		}
		if err != nil {
			return fmt.Errorf("migration %s: %w", m.name, err)
		}
	}
	return nil
}

// Tx is a write transaction; every one bumps the global change counter, and
// the counter of each engagement whose state or chat it writes.
type Tx struct {
	*sql.Tx
	touched map[string]bool
	now     func() time.Time
}

// stamp is the transaction's time as stored (the database's clock).
func (tx *Tx) stamp() string {
	if tx.now == nil {
		return time.Now().UTC().Format(time.RFC3339)
	}
	return tx.now().UTC().Format(time.RFC3339)
}

// touch marks eng as changed by this transaction.
func (tx *Tx) touch(eng string) {
	if tx.touched == nil {
		tx.touched = map[string]bool{}
	}
	tx.touched[eng] = true
}

// Tx runs fn in one write transaction and bumps the change counters, so
// readers (the index, chat polling) can tell that something changed.
func (d *DB) Tx(fn func(*Tx) error) error {
	_, err := d.tx("", fn)
	return err
}

// TxFor is Tx for a change to engagement eng: its own counter is bumped
// even when fn writes nothing of it.
func (d *DB) TxFor(eng string, fn func(*Tx) error) error {
	_, err := d.TxForSeq(eng, fn)
	return err
}

// TxForSeq is TxFor that also returns the engagement's counter after the
// commit.
func (d *DB) TxForSeq(eng string, fn func(*Tx) error) (int64, error) {
	if eng == "" {
		return 0, errors.New("TxFor: no engagement")
	}
	return d.tx(eng, fn)
}

func (d *DB) tx(eng string, fn func(*Tx) error) (int64, error) { return d.txOn(d.Begin, eng, fn) }

// txOn is tx in the transaction that begin starts.
func (d *DB) txOn(begin func() (*sql.Tx, error), eng string, fn func(*Tx) error) (int64, error) {
	stx, err := begin()
	if err != nil {
		return 0, err
	}
	// after a panic in fn too: a transaction left open holds the write lock.
	// Nothing after a commit
	defer stx.Rollback()
	tx := &Tx{Tx: stx, now: d.now}
	if eng != "" {
		tx.touch(eng)
	}
	if err := fn(tx); err != nil {
		return 0, err
	}
	if _, err := stx.Exec("UPDATE changes SET seq = seq + 1 WHERE id = 1"); err != nil {
		return 0, err
	}
	var seq int64
	for _, e := range slices.Sorted(maps.Keys(tx.touched)) {
		var s int64
		if err := stx.QueryRow(`INSERT INTO changes_eng(eng, seq) VALUES (?, 1)
			ON CONFLICT(eng) DO UPDATE SET seq = seq + 1 RETURNING seq`, e).Scan(&s); err != nil {
			return 0, err
		}
		if e == eng {
			seq = s
		}
	}
	return seq, stx.Commit()
}

// Seq is the global change counter.
func (d *DB) Seq() (int64, error) {
	var s int64
	err := d.QueryRow("SELECT seq FROM changes WHERE id = 1").Scan(&s)
	return s, err
}

// SeqFor is an engagement's change counter (0 when it never changed).
func (d *DB) SeqFor(eng string) (int64, error) {
	var s int64
	err := d.QueryRow("SELECT seq FROM changes_eng WHERE eng = ?", eng).Scan(&s)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return s, err
}

// EngSeqs returns every engagement's change counter (one query).
func (d *DB) EngSeqs() (map[string]int64, error) {
	return pairs[string, int64](d, "SELECT eng, seq FROM changes_eng")
}

var ErrNotFound = errors.New("not found")

func (d *DB) stamp() string { return d.now().UTC().Format(time.RFC3339) }
