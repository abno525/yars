package web

import (
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// rowCount is the form's n, at most the fields it sent: a row cut off here
// would be dropped by the save, and a row nobody sent is none.
func rowCount(form url.Values) int {
	n, _ := strconv.Atoi(form.Get("n"))
	return min(max(n, 0), len(form))
}

// rowOp is the rows of an editor after its button op: "add" (not past most),
// "del-<i>", or "draw", the rows as they were posted (a draft the browser
// kept). ok is false for a save.
func rowOp[T any](rows []T, op string, most int) (out []T, ok bool) {
	switch {
	case op == "add":
		if len(rows) < most {
			var empty T
			rows = append(slices.Clone(rows), empty)
		}
		return rows, true
	case strings.HasPrefix(op, "del-"):
		if i, err := strconv.Atoi(strings.TrimPrefix(op, "del-")); err == nil && i >= 0 && i < len(rows) {
			rows = slices.Delete(slices.Clone(rows), i, i+1)
		}
		return rows, true
	case op == "draw":
		return rows, true
	}
	return rows, false
}
