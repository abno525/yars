package db

import (
	"database/sql"
	"time"
)

// ReservationLife is how long a finding number stays reserved.
const ReservationLife = 30 * 24 * time.Hour

// reservedSince is the oldest time of a reservation that has not ended, as
// stored.
func (d *DB) reservedSince() string {
	return d.now().Add(-ReservationLife).UTC().Format(time.RFC3339)
}

// Reserved are eng's reserved finding numbers with who has each, without the
// ended ones.
func (d *DB) Reserved(eng string) (map[int]string, error) {
	rows, err := d.Query("SELECT num, username FROM id_reservations WHERE eng = ? AND created >= ?", eng, d.reservedSince())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int]string{}
	for rows.Next() {
		var n int
		var user string
		if err := rows.Scan(&n, &user); err != nil {
			return nil, err
		}
		out[n] = user
	}
	return out, rows.Err()
}

// Reserve writes nums down for user, all or none, and removes eng's ended
// rows first: one would block its number. A number somebody has is an error.
// The caller holds the engagement's lock. It is not a change of the
// engagement, so no change counter moves.
func (d *DB) Reserve(eng, user string, nums []int) error {
	return d.plain(func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM id_reservations WHERE eng = ? AND created < ?", eng, d.reservedSince()); err != nil {
			return err
		}
		for _, n := range nums {
			if _, err := tx.Exec("INSERT INTO id_reservations(eng, num, username, created) VALUES (?, ?, ?, ?)", eng, n, user, d.stamp()); err != nil {
				return err
			}
		}
		return nil
	})
}

// DropReservations removes the rows of numbers that are findings now,
// whoever had them. No change counter moves.
func (d *DB) DropReservations(eng string, nums []int) error {
	if len(nums) == 0 {
		return nil
	}
	return d.plain(func(tx *sql.Tx) error {
		for _, n := range nums {
			if _, err := tx.Exec("DELETE FROM id_reservations WHERE eng = ? AND num = ?", eng, n); err != nil {
				return err
			}
		}
		return nil
	})
}

// plain runs fn in one write transaction that moves no change counter, which
// Tx does.
func (d *DB) plain(fn func(tx *sql.Tx) error) error {
	tx, err := d.Begin() // immediate: the write lock is taken here
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}
