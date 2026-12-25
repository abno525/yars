package main

import (
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// exportRow is the one row of acme's export history and its findings.
func exportRow(t *testing.T, d *db.DB) (db.ExportRecord, []store.SentItem) {
	t.Helper()
	h, err := d.Exports("acme", 10)
	if err != nil || len(h) != 1 {
		t.Fatalf("history %+v %v", h, err)
	}
	var items []store.SentItem
	if err := json.Unmarshal([]byte(h[0].Findings), &items); err != nil {
		t.Fatal(err)
	}
	return h[0], items
}

// hookFor adds a webhook that takes exports and changes of a status; what it
// returns lists the payloads that wait for it, by event.
func hookFor(t *testing.T, d *db.DB) func() map[string][]string {
	t.Helper()
	id, err := d.AddWebhook(db.Webhook{URL: "http://127.0.0.1:9/hook", Events: []string{store.EventExport, store.EventStatus}, Enabled: true, AllEngs: true, Full: true})
	if err != nil {
		t.Fatal(err)
	}
	return func() map[string][]string {
		l, err := d.Deliveries(id, 50)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string][]string{}
		for _, x := range l {
			out[x.Event] = append(out[x.Event], x.Payload)
		}
		return out
	}
}

// A send by the command has a row in the history as one from the website: what
// became of each finding, with the server's key. The webhooks are told of the
// send and of the finding it marked.
func TestExportCLIRecordsASend(t *testing.T) {
	n := 0
	_, d, _, _, base, run := jiraFixture(t, func(_ *store.Store, w http.ResponseWriter, r *http.Request) bool {
		if newIssue(r) {
			if n++; n == 1 {
				w.WriteHeader(500)
				return true
			}
		}
		return false
	})
	queued := hookFor(t, d)
	if code, log, err := run("--mark", "--as", "dora", "acme"); code != 1 {
		t.Fatalf("code %d, %v\n%s", code, err, log)
	}
	rec, items := exportRow(t, d)
	url := base + "/browse/PEN-1"
	if rec.By != "cli" || rec.Destination != "jira" || rec.OK || !strings.Contains(rec.Error, "HTTP 500") || rec.URL != url || rec.SentAs != "server" {
		t.Errorf("the row: %+v", rec)
	}
	if len(items) != 2 || items[0].ID != "F-001" || items[0].OK || !items[0].Retryable() || !strings.Contains(items[0].Error, "HTTP 500") {
		t.Fatalf("the findings: %+v", items)
	}
	if two := items[1]; two.ID != "F-002" || !two.OK || !two.Marked || two.Error != "" || two.URL != url || two.Action != "created" {
		t.Errorf("F-002: %+v", two)
	}
	q := queued()
	if l := q[store.EventExport]; len(l) != 1 || !strings.Contains(l[0], `"actor":"cli"`) || !strings.Contains(l[0], `"ok":false`) || !strings.Contains(l[0], `"findings":["F-001","F-002"]`) {
		t.Errorf("the webhook's exports: %q", l)
	}
	if l := q[store.EventStatus]; len(l) != 1 || !strings.Contains(l[0], `"actor":"dora"`) || !strings.Contains(l[0], `"to":"reported"`) {
		t.Errorf("the webhook's changes of a status: %q", l)
	}
}

// What was not tried says why in the row, and can be sent again from the page.
func TestExportCLIRecordsWhatWasNotTried(t *testing.T) {
	_, d, _, _, _, run := jiraFixture(t, func(_ *store.Store, w http.ResponseWriter, r *http.Request) bool {
		if newIssue(r) {
			w.WriteHeader(429)
			return true
		}
		return false
	})
	run("acme")
	if _, items := exportRow(t, d); len(items) != 2 || !items[1].Retryable() || items[1].SentAs != "" || items[1].Error != "not sent: the service asked for a pause" {
		t.Errorf("the findings: %+v", items)
	}
}

// A file has a row too. One that is not written says so without the path,
// which is the server's; a command that is refused has none.
func TestExportCLIRecordsAFile(t *testing.T) {
	for what, c := range map[string]struct {
		out  string
		code int
		err  string
	}{
		"written":     {"r.html", 0, ""},
		"not written": {"nowhere/r.html", 1, "the file is not written"},
	} {
		t.Run(what, func(t *testing.T) {
			dir := exportFixture(t)
			d := openDB(t, dir)
			queued := hookFor(t, d)
			args := []string{"--data", dir, "--exporter", "confluence", "--out", filepath.Join(t.TempDir(), c.out), "acme", "F-001"}
			if code, err := cmdExport(args, io.Discard); code != c.code || (err != nil) != (c.err != "") {
				t.Fatalf("code %d, %v", code, err)
			}
			rec, items := exportRow(t, d)
			if rec.By != "cli" || rec.Destination != "confluence" || rec.OK != (c.err == "") || rec.Error != c.err || rec.SentAs != "" {
				t.Errorf("the row: %+v", rec)
			}
			if len(items) != 1 || items[0].ID != "F-001" || items[0].OK != (c.err == "") || items[0].Error != c.err {
				t.Errorf("the findings: %+v", items)
			}
			if l := queued()[store.EventExport]; len(l) != 1 {
				t.Errorf("the webhook's exports: %q", l)
			}
		})
	}
	t.Run("refused", func(t *testing.T) {
		dir := exportFixture(t)
		if code, err := cmdExport([]string{"--data", dir, "--exporter", "confluence", "acme", "F-009"}, io.Discard); code != 2 || err == nil {
			t.Fatalf("code %d, %v", code, err)
		}
		if h, err := openDB(t, dir).Exports("acme", 10); err != nil || len(h) != 0 {
			t.Errorf("history %+v %v", h, err)
		}
	})
}
