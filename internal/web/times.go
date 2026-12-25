package web

import (
	"html/template"
	"time"
)

// Times on the pages. The server stores and writes UTC; a page shows a time
// in the zone of whoever looks at it. So a time is written as an element
// that carries the instant (datetime, UTC), its shape (data-t) and a UTC
// text, and the page's script (app.js yarsTimes) writes the same shape in
// the browser's zone into it, at load and after every swap. Without the
// script the page shows UTC. Nothing here reads the server's own zone.
//
// The shapes have fixed widths, so no column moves when the script runs.
const (
	shapeFull      = "full"      // 2006-01-02 15:04
	shapeDay       = "day"       // 2006-01-02
	shapeClock     = "clock"     // 15:04
	shapeToday     = "today"     // 15:04 today, else 02 Jan
	shapeTodayFull = "todayfull" // 15:04 today, else 02 Jan 15:04
)

var timeLayouts = map[string]string{shapeFull: "2006-01-02 15:04", shapeDay: "2006-01-02", shapeClock: "15:04"}

// timeEl is the element of t in one of the shapes that do not depend on
// today; "" for the zero time. The element is made from a time value only,
// never from text a person wrote.
func timeEl(t time.Time, shape string) template.HTML { return timeElNow(t, shape, time.Time{}) }

// timeElNow is timeEl for every shape; now decides what "today" is in the
// text the server writes (the UTC day: the script decides it again by the
// viewer's day).
func timeElNow(t time.Time, shape string, now time.Time) template.HTML {
	if t.IsZero() {
		return ""
	}
	t = t.UTC()
	layout, ok := timeLayouts[shape]
	if !ok {
		now = now.UTC()
		switch {
		case t.Year() == now.Year() && t.YearDay() == now.YearDay():
			layout = "15:04"
		case shape == shapeTodayFull:
			layout = "02 Jan 15:04"
		default:
			shape, layout = shapeToday, "02 Jan"
		}
	}
	return template.HTML(`<time datetime="` + t.Format("2006-01-02T15:04:05Z") + `" data-t="` + shape + `">` + t.Format(layout) + `</time>`)
}

// timeElAt is timeEl for a stored RFC 3339 time: "" for none, and a value
// that is no time as it is (escaped).
func timeElAt(at, shape string) template.HTML {
	if at == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return template.HTML(template.HTMLEscapeString(at))
	}
	return timeEl(t, shape)
}

// boardClock is a stored time as the team board shows it: the clock today,
// the day before that (with the clock when withTime). now is the clock of
// the request.
func boardClock(at string, withTime bool, now time.Time) template.HTML {
	t, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return template.HTML(template.HTMLEscapeString(at))
	}
	shape := shapeToday
	if withTime {
		shape = shapeTodayFull
	}
	return timeElNow(t, shape, now)
}

// day is a stored RFC 3339 time as a page shows a date: the day in the
// viewer's zone (timeElAt; "" when unset).
func day(at string) template.HTML { return timeElAt(at, shapeDay) }

// when is a stored RFC 3339 time as a page shows date and minute, in the
// viewer's zone (timeElAt).
func when(at string) template.HTML { return timeElAt(at, shapeFull) }

// serverWhen shows a stored RFC 3339 time as date and minute in the server's
// own zone: the audit log's page, whose day filter is the server's too.
func serverWhen(at string) string {
	t, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return at
	}
	return t.Local().Format("2006-01-02 15:04")
}

// ending shows only the last four characters of a key: "…3f2a".
func ending(key string) string {
	r := []rune(key)
	if len(r) > 4 {
		r = r[len(r)-4:]
	}
	return "…" + string(r)
}
