package db

import (
	"database/sql"
	"errors"
	"time"
)

// KeyTTL is how long the idempotency key of an MCP call is kept.
const KeyTTL = 24 * time.Hour

var (
	// ErrKeyReused: the key was used with another tool or other arguments.
	ErrKeyReused = errors.New("the idempotency key was used for another call")
	// ErrKeyPending: the call that holds the key has not answered yet.
	ErrKeyPending = errors.New("a call with this idempotency key is still running")
)

// KeyBegin reserves key of token for a call of tool whose arguments hash to
// args, in one write transaction, so that two calls with one key never both
// run. done reports that the call with that key answered before: answer is
// what it answered. ErrKeyReused and ErrKeyPending refuse the call. Keys
// older than KeyTTL (the database's clock) go first.
func (d *DB) KeyBegin(token int64, key, tool, args string) (answer string, done bool, err error) {
	tx, err := d.Begin() // immediate: the write lock is taken here
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM mcp_keys WHERE created < ?", d.now().Add(-KeyTTL).UTC().Format(time.RFC3339)); err != nil {
		return "", false, err
	}
	var oldTool, oldArgs string
	var isDone bool
	err = tx.QueryRow("SELECT tool, args, answer, done FROM mcp_keys WHERE token = ? AND key = ?", token, key).Scan(&oldTool, &oldArgs, &answer, &isDone)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := tx.Exec("INSERT INTO mcp_keys(token, key, tool, args, created) VALUES (?, ?, ?, ?, ?)", token, key, tool, args, d.stamp()); err != nil {
			return "", false, err
		}
		return "", false, tx.Commit()
	case err != nil:
		return "", false, err
	case oldTool != tool || oldArgs != args:
		return "", false, ErrKeyReused
	case !isDone:
		return "", false, ErrKeyPending
	}
	return answer, true, nil
}

// KeyDone keeps the answer of the call that reserved key of token.
func (d *DB) KeyDone(token int64, key, answer string) error {
	_, err := d.Exec("UPDATE mcp_keys SET answer = ?, done = 1 WHERE token = ? AND key = ?", answer, token, key)
	return err
}

// KeyDrop forgets key of token: its call was refused, so a retry runs again.
func (d *DB) KeyDrop(token int64, key string) error {
	_, err := d.Exec("DELETE FROM mcp_keys WHERE token = ? AND key = ? AND done = 0", token, key)
	return err
}
