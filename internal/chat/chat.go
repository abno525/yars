// Package chat models a finding's append-only chat.jsonl: threaded
// messages, optional section anchors, resolve/reopen markers and workflow
// event lines.
package chat

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const MaxText = 10000

type Message struct {
	ID       string    `json:"id"`
	TS       time.Time `json:"ts"`
	User     string    `json:"user"`
	Text     string    `json:"text,omitempty"`
	Section  string    `json:"section,omitempty"`
	Reply    string    `json:"reply,omitempty"`
	Resolves string    `json:"resolves,omitempty"`
	Reopens  string    `json:"reopens,omitempty"`
	Event    string    `json:"event,omitempty"`
	// Kind marks a thread opened by YARS itself: KindCheck for a violation
	// a check run found ("" = a person's message).
	Kind string `json:"kind,omitempty"`
	// Edited is when its writer last changed the text (zero: never). Deleted:
	// its writer, a director or a lead took it back; the line keeps its place,
	// user and time, and its Text is empty. DeletedBy is who did, "" for a
	// message deleted before that was kept: its writer.
	Edited    time.Time `json:"edited,omitzero"`
	Deleted   bool      `json:"deleted,omitempty"`
	DeletedBy string    `json:"deleted_by,omitempty"`
	// Token is the number of the API token the row was written through (an
	// MCP call); 0 for a person's own action.
	Token int64 `json:"token,omitempty"`
}

// Own reports whether m is a message a person wrote: not a workflow event,
// not a resolve or reopen marker, not a check run's thread and not a reply
// the AI wrote for someone (its User is the person it was written for). Only
// such a message can be edited, by its user, or deleted.
func (m Message) Own() bool {
	return m.Event == "" && m.Resolves == "" && m.Reopens == "" && m.Kind == ""
}

// KindCheck is the Kind of a thread a check run opened for a violation.
const KindCheck = "check"

// KindAI is the Kind of a reply the AI wrote for a user in a check's thread
// (Fix with AI, R7): it is marked as done by AI.
const KindAI = "ai"

// Parse decodes JSONL, skipping blank, invalid and id-less lines.
func Parse(b []byte) []Message {
	var out []Message
	for _, line := range bytes.Split(b, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var m Message
		if json.Unmarshal(line, &m) != nil || m.ID == "" {
			continue
		}
		out = append(out, m)
	}
	return out
}

// Line encodes one message as a JSONL line.
func Line(m Message) ([]byte, error) {
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func NewID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}

type Thread struct {
	Root       Message
	Replies    []Message
	Resolved   bool
	ResolvedBy string
}

// ByPeople reports whether a person wrote in the thread: every thread but a
// check's that nobody answered. Such a thread goes with a finding that moves.
func (t Thread) ByPeople() bool {
	return t.Root.Kind != KindCheck || slices.ContainsFunc(t.Replies, func(r Message) bool { return r.Kind == "" })
}

// Item is one entry of the timeline: an event line or a thread.
type Item struct {
	Event  *Message
	Thread *Thread
}

// Timeline folds messages into events and threads, ordered by first message.
// A thread is resolved by its resolve marker and open again after a reopen
// marker or a person's reply: a reply to a resolved thread (over MCP, or
// from a page that still showed it open) is a question nobody would see
// there. A reply the AI wrote (KindAI) changes nothing: the check run that
// follows a fix resolves or reopens by what it finds. Every reader folds
// through here, so the page, the counts, the inbox and MCP agree.
func Timeline(msgs []Message) []Item {
	var items []Item
	threads := map[string]*Thread{}
	for _, m := range msgs {
		switch {
		case m.Event != "":
			m := m
			items = append(items, Item{Event: &m})
		case m.Reply != "":
			if t := threads[m.Reply]; t != nil {
				t.Replies = append(t.Replies, m)
				if m.Kind != KindAI {
					t.Resolved, t.ResolvedBy = false, ""
				}
			}
		case m.Resolves != "":
			if t := threads[m.Resolves]; t != nil {
				t.Resolved, t.ResolvedBy = true, m.User
			}
		case m.Reopens != "":
			if t := threads[m.Reopens]; t != nil {
				t.Resolved, t.ResolvedBy = false, ""
			}
		default:
			t := &Thread{Root: m}
			threads[m.ID] = t
			items = append(items, Item{Thread: t})
		}
	}
	return items
}

// OpenCount counts unresolved threads, in total and per section ("" = general).
func OpenCount(msgs []Message) (int, map[string]int) {
	by := map[string]int{}
	total := 0
	for _, it := range Timeline(msgs) {
		if it.Thread != nil && !it.Thread.Resolved {
			total++
			by[it.Thread.Root.Section]++
		}
	}
	return total, by
}

// Validate checks a new message against the existing ones.
func Validate(existing []Message, m Message) error {
	refs := 0
	for _, r := range []string{m.Reply, m.Resolves, m.Reopens} {
		if r != "" {
			refs++
		}
	}
	if refs > 1 {
		return errors.New("a message can reply, resolve or reopen — only one")
	}
	if m.Resolves == "" && m.Reopens == "" {
		text := strings.TrimSpace(m.Text)
		if text == "" {
			return errors.New("message is empty")
		}
		if utf8.RuneCountInString(text) > MaxText {
			return errors.New("message is longer than 10000 characters")
		}
	}
	ref := m.Reply + m.Resolves + m.Reopens
	if ref == "" {
		return nil
	}
	for _, e := range existing {
		if e.ID == ref {
			if e.Event != "" || e.Reply != "" || e.Resolves != "" || e.Reopens != "" {
				return errors.New("can only reply to, resolve or reopen a thread")
			}
			if m.Reply != "" {
				return nil
			}
			// resolving again would change nothing, and neither would
			// reopening an open thread
			for _, it := range Timeline(existing) {
				if t := it.Thread; t != nil && t.Root.ID == ref {
					switch {
					case m.Resolves != "" && t.Resolved:
						return errors.New("thread already resolved")
					case m.Reopens != "" && !t.Resolved:
						return errors.New("thread is not resolved")
					}
				}
			}
			return nil
		}
	}
	return errors.New("unknown thread " + ref)
}
