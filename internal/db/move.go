package db

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/chat"
)

// Move is a finding that was moved to another engagement, or is being moved
// (Done false): where it was, and where it is now (ToEng "": that engagement
// is deleted). Team are the accounts the move adds to the new team.
type Move struct {
	FromEng, FromFid, FromDir, ToEng, ToFid, ToDir string
	By, At                                         string
	Team                                           []string
	Done                                           bool
}

const moveCols = "from_eng, from_fid, from_dir, to_eng, to_fid, to_dir, by_user, at, team, done"

func scanMove(sc interface{ Scan(...any) error }) (Move, error) {
	var m Move
	var team string
	err := sc.Scan(&m.FromEng, &m.FromFid, &m.FromDir, &m.ToEng, &m.ToFid, &m.ToDir, &m.By, &m.At, &team, &m.Done)
	if team != "" {
		m.Team = strings.Fields(team)
	}
	return m, err
}

func (d *DB) moves(where string, args ...any) ([]Move, error) {
	rows, err := d.Query("SELECT "+moveCols+" FROM moves WHERE "+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Move
	for rows.Next() {
		m, err := scanMove(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// PutMove records that a finding begins to move (m.Done is not read). A
// finding that has a row already is an error.
func (tx *Tx) PutMove(m Move) error {
	tx.touch(m.FromEng)
	_, err := tx.Exec("INSERT INTO moves("+moveCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)",
		m.FromEng, m.FromFid, m.FromDir, m.ToEng, m.ToFid, m.ToDir, m.By, m.At, strings.Join(m.Team, " "))
	return err
}

// EndMove marks the move of finding eng/fid as done.
func (tx *Tx) EndMove(eng, fid string) error {
	tx.touch(eng)
	_, err := tx.Exec("UPDATE moves SET done = 1 WHERE from_eng = ? AND from_fid = ?", eng, fid)
	return err
}

// DropMove forgets the move of finding eng/fid while it is not done.
func (tx *Tx) DropMove(eng, fid string) error {
	tx.touch(eng)
	_, err := tx.Exec("DELETE FROM moves WHERE from_eng = ? AND from_fid = ? AND done = 0", eng, fid)
	return err
}

// talkSQL follow the rows of table chat from finding ?1/?2 to finding ?3/?4:
// the earlier texts of its messages, who hid its threads, and the notices
// about them, which lead to the folder ?5.
var talkSQL = []string{
	"UPDATE chat_edits SET eng = ?3, fid = ?4 WHERE eng = ?1 AND fid = ?2 AND msg IN (SELECT id FROM chat WHERE eng = ?3 AND fid = ?4)",
	"UPDATE OR REPLACE chat_hidden SET eng = ?3, fid = ?4 WHERE eng = ?1 AND fid = ?2 AND thread_id IN (SELECT id FROM chat WHERE eng = ?3 AND fid = ?4)",
	"UPDATE notifications SET eng = ?3, fid = ?4, dir = ?5 WHERE eng = ?1 AND fid = ?2 AND thread IN (SELECT id FROM chat WHERE eng = ?3 AND fid = ?4)",
}

// followTalk runs talkSQL.
func (tx *Tx) followTalk(eng, fid, toEng, toFid, toDir string) error {
	for i, q := range talkSQL {
		args := []any{eng, fid, toEng, toFid}
		if i == len(talkSQL)-1 {
			args = append(args, toDir)
		}
		if _, err := tx.Exec(q, args...); err != nil {
			return err
		}
	}
	return nil
}

// MoveTalk gives the threads people wrote in to the new finding of m: the
// messages with their edits, who hid them, and the notices about them. What
// the workflow wrote stays, and so does a check's thread nobody answered. The
// other notices of the old finding are marked read. A second call finds
// nothing more to do.
func (tx *Tx) MoveTalk(m Move) error {
	tx.touch(m.FromEng)
	tx.touch(m.ToEng)
	msgs, err := tx.Messages(m.FromEng, m.FromFid)
	if err != nil {
		return err
	}
	for _, it := range chat.Timeline(msgs) {
		th := it.Thread
		if th == nil || th.Root.Kind == chat.KindCheck && !slices.ContainsFunc(th.Replies, func(r chat.Message) bool { return r.Kind == "" }) {
			continue
		}
		if _, err := tx.Exec("UPDATE chat SET eng = ?3, fid = ?4 WHERE eng = ?1 AND fid = ?2 AND (id = ?5 OR reply = ?5 OR resolves = ?5 OR reopens = ?5)",
			m.FromEng, m.FromFid, m.ToEng, m.ToFid, th.Root.ID); err != nil {
			return err
		}
	}
	if err := tx.followTalk(m.FromEng, m.FromFid, m.ToEng, m.ToFid, m.ToDir); err != nil {
		return err
	}
	_, err = tx.Exec("UPDATE notifications SET read = 1 WHERE eng = ? AND fid = ? AND read = 0", m.FromEng, m.FromFid)
	return err
}

// TakeBackTalk gives everything the new finding of m has back to the old one,
// for a move whose files never landed: its number is new, so all of it came
// with the move. The move's own event goes.
func (tx *Tx) TakeBackTalk(m Move, event string) error {
	tx.touch(m.FromEng)
	tx.touch(m.ToEng)
	if _, err := tx.Exec("DELETE FROM chat WHERE eng = ? AND fid = ? AND event = ?", m.ToEng, m.ToFid, event); err != nil {
		return err
	}
	if _, err := tx.Exec("UPDATE chat SET eng = ?3, fid = ?4 WHERE eng = ?1 AND fid = ?2", m.ToEng, m.ToFid, m.FromEng, m.FromFid); err != nil {
		return err
	}
	return tx.followTalk(m.ToEng, m.ToFid, m.FromEng, m.FromFid, m.FromDir)
}

// Moved reports, inside a transaction, whether finding eng/fid was moved away
// or is being moved.
func (tx *Tx) Moved(eng, fid string) (bool, error) {
	var is bool
	err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM moves WHERE from_eng = ? AND from_fid = ?)", eng, fid).Scan(&is)
	return is, err
}

// Moving reports whether a move of finding eng/fid is not finished.
func (d *DB) Moving(eng, fid string) (bool, error) {
	var is bool
	err := d.QueryRow("SELECT EXISTS(SELECT 1 FROM moves WHERE from_eng = ? AND from_fid = ? AND done = 0)", eng, fid).Scan(&is)
	return is, err
}

// MoveFrom returns the move of finding eng/fid (false: it has none).
func (d *DB) MoveFrom(eng, fid string) (Move, bool, error) {
	m, err := scanMove(d.QueryRow("SELECT "+moveCols+" FROM moves WHERE from_eng = ? AND from_fid = ?", eng, fid))
	if errors.Is(err, sql.ErrNoRows) {
		return Move{}, false, nil
	}
	return m, err == nil, err
}

// MovesFrom lists the findings that were moved out of eng, by number.
func (d *DB) MovesFrom(eng string) ([]Move, error) {
	return d.moves("from_eng = ? AND done = 1 ORDER BY from_fid", eng)
}

// MovesTo lists the moves that finding eng/fid came by (at most one, but for
// a database changed by hand).
func (d *DB) MovesTo(eng, fid string) ([]Move, error) {
	return d.moves("to_eng = ? AND to_fid = ? ORDER BY from_eng, from_fid", eng, fid)
}

// OpenMoves lists the moves that are not finished, in the order they began.
func (d *DB) OpenMoves() ([]Move, error) {
	return d.moves("done = 0 ORDER BY at, from_eng, from_fid")
}

// MoveStamp changes with every move that begins, ends or is taken back: the
// number of rows, of open ones, and the newest time.
func (d *DB) MoveStamp() (string, error) {
	var n, open int64
	var at string
	err := d.QueryRow("SELECT count(*), COALESCE(sum(done = 0), 0), COALESCE(max(at), '') FROM moves").Scan(&n, &open, &at)
	return fmt.Sprintf("%d.%d.%s", n, open, at), err
}
