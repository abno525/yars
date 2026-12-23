package webhook

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// waitFor polls cond until it holds or a generous deadline passes.
func waitFor(cond func() bool) bool {
	deadline := time.Now().Add(10 * time.Second)
	for !cond() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	return cond()
}

// A webhook whose receiver does not answer holds its own deliveries only:
// another webhook's delivery of the same event arrives meanwhile. A stop
// cuts the held try and records nothing of it.
func TestSlowWebhookHoldsNoOther(t *testing.T) {
	s, d, _ := newService(t)
	release := make(chan struct{})
	var slowHits atomic.Int32
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slowHits.Add(1)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(release); slow.Close() })
	fast := &receiver{statuses: []int{204}}
	fsrv := httptest.NewServer(fast)
	defer fsrv.Close()
	// the client's own timeout is far beyond the test: only the stop ends the
	// held try
	s.Client = &http.Client{Timeout: time.Hour}
	slowID, _, _ := s.Create(slow.URL, Events, everything, "dora") // made first: its delivery is the older one
	if _, _, err := s.Create(fsrv.URL, Events, everything, "dora"); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { s.Run(stop); close(done) }()
	s.Handle(returned())
	if !waitFor(func() bool { return fast.count() == 1 && slowHits.Load() == 1 }) {
		t.Fatalf("the other webhook got %d while the slow one held its try (%d)", fast.count(), slowHits.Load())
	}
	close(stop)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop: the held try was not cut")
	}
	if l, _ := d.Deliveries(slowID, 1); l[0].State != db.DeliveryPending || l[0].Attempts != 0 || l[0].Error != "" {
		t.Fatalf("a try cut by the stop was recorded: %+v", l[0])
	}
	if h, _, _ := d.WebhookByID(slowID); h.Failures != 0 {
		t.Fatalf("counted: %+v", h)
	}
}

// An engagement is deleted while an event of it is being sent: that delivery
// is gone, and the end of its try is not written on the next one, which is
// sent as any other.
func TestDeletedWhileSending(t *testing.T) {
	s, d, _ := newService(t)
	rc := &receiver{statuses: []int{204}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rc.count() == 0 {
			if err := d.DeleteEngagement(db.DeletedEngagement{Eng: "demo", Type: "pentest", DeletedBy: "dora"}, ""); err != nil {
				t.Error(err)
			}
			s.Handle(store.Event{Kind: store.EventEngDeleted, Actor: "dora", Eng: "demo", Type: "pentest"})
		}
		rc.ServeHTTP(w, r)
	}))
	defer srv.Close()
	id, _, err := s.Create(srv.URL, Events, everything, "dora")
	if err != nil {
		t.Fatal(err)
	}
	s.Handle(store.Event{Kind: store.EventEngArchived, Actor: "dora", Eng: "demo", Action: "archive"})
	for range 2 {
		if _, err := s.RunDue(); err != nil {
			t.Fatal(err)
		}
	}
	var sent []string
	for _, r := range rc.reqs {
		sent = append(sent, r.event)
	}
	if !slices.Equal(sent, []string{store.EventEngArchived, store.EventEngDeleted}) {
		t.Errorf("sent %v", sent)
	}
	if l, err := d.Deliveries(id, 10); err != nil || len(l) != 1 || l[0].Event != store.EventEngDeleted || l[0].State != db.DeliveryOK || l[0].Attempts != 1 {
		t.Errorf("deliveries %+v %v", l, err)
	}
}

// RunDue while Run sends: each delivery is sent once, and a webhook's
// deliveries go one after the other.
func TestRunAndRunDueSendOnce(t *testing.T) {
	s, _, _ := newService(t)
	var mu sync.Mutex
	seen := map[string]int{}
	busy, overlap := atomic.Int32{}, atomic.Bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if busy.Add(1) > 1 {
			overlap.Store(true)
		}
		defer busy.Add(-1)
		mu.Lock()
		seen[r.Header.Get("X-YARS-Delivery")]++
		mu.Unlock()
		w.WriteHeader(204)
	}))
	defer srv.Close()
	if _, _, err := s.Create(srv.URL, Events, everything, "dora"); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { s.Run(stop); close(done) }()
	const n = 30
	for range n {
		s.Handle(returned())
		if _, err := s.RunDue(); err != nil {
			t.Fatal(err)
		}
	}
	if !waitFor(func() bool { p, _ := s.DB.PendingDeliveries(); return p == 0 }) {
		t.Fatal("deliveries left")
	}
	close(stop)
	<-done
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != n || overlap.Load() {
		t.Fatalf("%d deliveries seen, overlap %v", len(seen), overlap.Load())
	}
	for id, c := range seen {
		if c != 1 {
			t.Fatalf("delivery %s sent %d times", id, c)
		}
		if _, err := strconv.Atoi(id); err != nil {
			t.Fatalf("delivery header %q", id)
		}
	}
}
