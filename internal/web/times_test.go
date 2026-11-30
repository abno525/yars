package web

import (
	"html/template"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/db"
)

// A time on a page is an element with the instant in UTC and a UTC text; the
// browser writes the viewer's zone into it. The server's own zone is in no
// page: this server runs five and a half hours east of UTC and stores an
// instant whose local day is the next one.
func TestPagesWriteTimesInUTC(t *testing.T) {
	// The server's zone is the process's. Setting time.Local here races with
	// any goroutine still reading the clock (a connection of an earlier
	// test's server, say), so the test runs again in a child process that
	// starts in that zone and this one only waits for it.
	if os.Getenv("YARS_TEST_ZONE_CHILD") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestPagesWriteTimesInUTC$", "-test.count=1")
		cmd.Env = append(os.Environ(), "YARS_TEST_ZONE_CHILD=1", "TZ=Asia/Kolkata")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("the test in a server at UTC+05:30: %v\n%s", err, out)
		}
		return
	}
	if _, off := time.Now().Zone(); off != 5*3600+1800 {
		t.Fatalf("the child's zone is %d s east of UTC, not 19800: no zone data for Asia/Kolkata?", off)
	}
	e := setupSerial(t)
	at := time.Date(2026, 3, 1, 22, 40, 0, 0, time.UTC) // 2026-03-02 04:10 on this server
	const el = `<time datetime="2026-03-01T22:40:00Z" data-t="full">2026-03-01 22:40</time>`
	d := e.srv.Store.DB()
	if err := d.TxFor("acme", func(tx *db.Tx) error {
		if err := tx.AddMessage("acme", "F-001", chat.Message{ID: "msg1", TS: at, User: "bob", Text: "a question"}); err != nil {
			return err
		}
		return tx.AddMessage("acme", "F-001", chat.Message{ID: "ev1", TS: at, User: "alice", Event: "submit"})
	}); err != nil {
		t.Fatal(err)
	}
	page := e.do(t, "alice", "GET", fshort, nil, nil).Body.String()
	// the message and the workflow event
	if !strings.Contains(page, `<span class="muted time">`+el+`</span>`) || !strings.Contains(page, `<span class="time">`+el+`</span>`) {
		t.Fatalf("the chat's times:\n%s", between(page, `id="chat-list"`, `class="composer"`))
	}
	if strings.Contains(page, "04:10") || strings.Contains(page, "2026-03-02") {
		t.Fatal("the finding page holds the server's own zone")
	}
	// History: the same event, and every row's time is such an element
	hist := e.do(t, "alice", "GET", fshort+"/history?show=status", nil, nil).Body.String()
	if !strings.Contains(hist, `<span class="mono evtime">`+el+`</span>`) {
		t.Fatalf("History's time:\n%s", between(hist, `class="evlist`, `</section>`))
	}
	all := e.do(t, "alice", "GET", fshort+"/history", nil, nil).Body.String()
	rows, els := strings.Count(all, `<span class="mono evtime">`), len(regexp.MustCompile(`<span class="mono evtime"><time datetime="\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ" data-t="full">\d{4}-\d\d-\d\d \d\d:\d\d</time></span>`).FindAllString(all, -1))
	if rows == 0 || rows != els {
		t.Fatalf("History: %d rows, %d of them with a UTC time element", rows, els)
	}
	// a notification and a token: stored now, so the shape is what is pinned
	if _, err := d.AddNotification(db.Notification{User: "alice", Event: "reply", Eng: "acme", Dir: fdir, Fid: "F-001", Title: "SQL injection", Actor: "bob", Text: "hi"}); err != nil {
		t.Fatal(err)
	}
	notes := e.do(t, "alice", "GET", "/notifications", nil, nil).Body.String()
	if !regexp.MustCompile(`<time datetime="\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ" data-t="full">\d{4}-\d\d-\d\d \d\d:\d\d</time>`).MatchString(notes) {
		t.Fatalf("the notifications page has no UTC time element:\n%s", between(notes, `<tbody`, `</tbody>`))
	}
	if _, err := e.srv.Tokens.Add("alice"); err != nil {
		t.Fatal(err)
	}
	set := e.do(t, "alice", "GET", "/settings", nil, nil).Body.String()
	if !regexp.MustCompile(`<time datetime="\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ" data-t="day">\d{4}-\d\d-\d\d</time>`).MatchString(set) {
		t.Fatalf("a token's Created is no UTC time element:\n%s", between(set, `id="tokens"`, `</section>`))
	}
}

// The element's shapes, with the clock handed in for the two that depend on
// today: 23:30 UTC yesterday is a date, 00:10 UTC today a clock, whatever
// the server's own zone and day are.
func TestTimeElement(t *testing.T) {
	at := time.Date(2026, 3, 1, 22, 40, 5, 0, time.FixedZone("west", -8*3600)) // 2026-03-02 06:40:05 UTC
	for shape, want := range map[string]string{
		shapeFull:  `<time datetime="2026-03-02T06:40:05Z" data-t="full">2026-03-02 06:40</time>`,
		shapeDay:   `<time datetime="2026-03-02T06:40:05Z" data-t="day">2026-03-02</time>`,
		shapeClock: `<time datetime="2026-03-02T06:40:05Z" data-t="clock">06:40</time>`,
	} {
		if got := timeEl(at, shape); got != template.HTML(want) {
			t.Errorf("%s: %s", shape, got)
		}
	}
	if got := timeEl(time.Time{}, shapeFull); got != "" {
		t.Errorf("no time: %q", got)
	}
	// a stored value that is no time is shown as it is, escaped; none is ""
	if got := timeElAt("<b>soon</b>", shapeFull); got != "&lt;b&gt;soon&lt;/b&gt;" {
		t.Errorf("a value that is no time: %q", got)
	}
	if got := timeElAt("", shapeDay); got != "" {
		t.Errorf("an empty value: %q", got)
	}
	if got := timeElAt("2026-03-01T22:40:00+05:30", shapeFull); got != `<time datetime="2026-03-01T17:10:00Z" data-t="full">2026-03-01 17:10</time>` {
		t.Errorf("a stored time with an offset: %s", got)
	}
	now := time.Date(2026, 3, 1, 0, 30, 0, 0, time.UTC)
	for _, c := range []struct {
		at       string
		withTime bool
		want     string
	}{
		{"2026-02-28T23:30:00Z", true, `<time datetime="2026-02-28T23:30:00Z" data-t="todayfull">28 Feb 23:30</time>`},
		{"2026-02-28T23:30:00Z", false, `<time datetime="2026-02-28T23:30:00Z" data-t="today">28 Feb</time>`},
		{"2026-03-01T00:10:00Z", true, `<time datetime="2026-03-01T00:10:00Z" data-t="todayfull">00:10</time>`},
		{"2026-03-01T00:10:00Z", false, `<time datetime="2026-03-01T00:10:00Z" data-t="today">00:10</time>`},
	} {
		if got := boardClock(c.at, c.withTime, now); got != template.HTML(c.want) {
			t.Errorf("boardClock(%s, %v): %s", c.at, c.withTime, got)
		}
	}
}

// The script that writes the viewer's zone. Only its text is checked: the
// conversion itself, daylight saving and the switch at midnight run in a
// browser.
func TestTimesScript(t *testing.T) {
	e := setup(t)
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	fill := jsFunc(t, js, "function yarsTimes(root)", "\n}\n")
	for _, want := range []string{"time[data-t]", "getAttribute('datetime')", ".textContent = ", "isNaN("} {
		if !strings.Contains(fill, want) {
			t.Errorf("yarsTimes lacks %q:\n%s", want, fill)
		}
	}
	text := jsFunc(t, js, "function yarsTimeText(d, shape, now)", "\n}\n")
	for _, want := range []string{"getFullYear()", "getMonth()", "getDate()", "getHours()", "getMinutes()", "yarsPad(", "'today'", "'todayfull'", "'day'", "'clock'"} {
		if !strings.Contains(text, want) {
			t.Errorf("yarsTimeText lacks %q:\n%s", want, text)
		}
	}
	// fixed shapes written by hand: a locale's own format would move columns
	for _, never := range []string{"toLocale", "Intl.", "innerHTML"} {
		if strings.Contains(fill, never) || strings.Contains(text, never) {
			t.Errorf("the time script uses %s", never)
		}
	}
	// at load and after every swap
	for _, want := range []string{"document.addEventListener('htmx:load', function (evt) { yarsTimes(evt.detail.elt || document); });", "yarsTimes(document);"} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js lacks %s", want)
		}
	}
}
