package db

import "database/sql"

// querier is what both *DB and *Tx can run reads on.
type querier interface {
	Query(string, ...any) (*sql.Rows, error)
	QueryRow(string, ...any) *sql.Row
}

// scanner is a row to read: of a query of one, or the next of many.
type scanner = interface{ Scan(...any) error }

// The readers below close their rows before they return. A transaction has one
// connection, so the next statement could not run beside open ones.

// each calls fn for every row of a query and stops at its first error.
func each(q querier, fn func(scanner) error, query string, args ...any) error {
	rows, err := q.Query(query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := fn(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// list reads every row of a query with scan; nil when there is none.
func list[T any](q querier, scan func(scanner) (T, error), query string, args ...any) ([]T, error) {
	var out []T
	err := each(q, func(r scanner) error {
		v, err := scan(r)
		if err == nil {
			out = append(out, v)
		}
		return err
	}, query, args...)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// values reads the one column of a query.
func values[T any](q querier, query string, args ...any) ([]T, error) {
	return list(q, func(r scanner) (v T, err error) {
		err = r.Scan(&v)
		return v, err
	}, query, args...)
}

// column is values of a text column.
func column(q querier, query string, args ...any) ([]string, error) {
	return values[string](q, query, args...)
}

// set reads the one column of a query as a set.
func set[K comparable](q querier, query string, args ...any) (map[K]bool, error) {
	l, err := values[K](q, query, args...)
	if err != nil {
		return nil, err
	}
	out := make(map[K]bool, len(l))
	for _, k := range l {
		out[k] = true
	}
	return out, nil
}

// pairs reads the two columns of a query as keys and their values.
func pairs[K comparable, V any](q querier, query string, args ...any) (map[K]V, error) {
	out := map[K]V{}
	err := each(q, func(r scanner) error {
		var k K
		var v V
		if err := r.Scan(&k, &v); err != nil {
			return err
		}
		out[k] = v
		return nil
	}, query, args...)
	if err != nil {
		return nil, err
	}
	return out, nil
}
