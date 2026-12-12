package store

import (
	"strings"

	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
)

// Override reports whether m's severity is set over the rating of its CVSS
// vector: another one than the rating, with a reason. One that differs
// without a reason is stale (a file pushed before the rule): the rating
// counts. rating is "" without a valid vector.
func Override(m finding.Meta) (rating string, over bool) {
	rating = cvss.Derive(m.CVSS, "")
	return rating, rating != "" && m.Severity != "" && m.Severity != rating && CleanSeverityReason(m.SeverityReason) != ""
}

// SeverityOf is the severity pages, lists and exports show: an override,
// else the vector's rating, else the stored severity.
func SeverityOf(m finding.Meta) string {
	if _, over := Override(m); over {
		return m.Severity
	}
	return cvss.Derive(m.CVSS, m.Severity)
}

// CleanSeverityReason is a severity's reason as stored: LF line ends (a text
// box sends CRLF), nothing around it.
func CleanSeverityReason(s string) string {
	return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
}
