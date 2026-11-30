package index

import (
	"testing"
	"time"

	"github.com/abno525/yars/internal/chat"
)

// A thread whose last line its writer deleted says Deleted where the row
// shows the last text (the inbox's Open threads), as the chat does: the line
// keeps its writer and time. A thread whose last line stands shows its text,
// also when an earlier line of it was deleted.
func TestThreadRowOfADeletedLastLine(t *testing.T) {
	at := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	var r Row
	chatFields(&r, []chat.Message{
		{ID: "a", User: "alice", TS: at, Text: "a question"},
		{ID: "a1", User: "bob", TS: at.Add(time.Minute), Reply: "a", Deleted: true},
		{ID: "b", User: "bob", TS: at.Add(2 * time.Minute), Deleted: true},
		{ID: "c", User: "carol", TS: at.Add(3 * time.Minute), Deleted: true},
		{ID: "c1", User: "alice", TS: at.Add(4 * time.Minute), Reply: "c", Text: "still here"},
	})
	if r.OpenThreads != 3 || len(r.Threads) != 3 {
		t.Fatalf("threads: %d, %+v", r.OpenThreads, r.Threads)
	}
	for i, want := range []Thread{
		{ID: "a", Starter: "alice", LastUser: "bob", LastText: "Deleted", LastTS: at.Add(time.Minute)},
		{ID: "b", Starter: "bob", LastUser: "bob", LastText: "Deleted", LastTS: at.Add(2 * time.Minute)},
		{ID: "c", Starter: "carol", LastUser: "alice", LastText: "still here", LastTS: at.Add(4 * time.Minute)},
	} {
		if got := r.Threads[i]; got != want {
			t.Errorf("thread %s: %+v, want %+v", want.ID, got, want)
		}
	}
}
