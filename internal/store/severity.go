package store

import (
	"fmt"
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

// Kept reports whether m's severity is from before YARS read CVSS 4.0: a
// complete 4.0 vector, another severity than its rating, and no reason for
// it. It counts until the CVSS rows are saved. What YARS writes, and what a
// push may bring, has the rating there or a reason.
func Kept(m finding.Meta) bool {
	rating, over := Override(m)
	return rating != "" && !over && m.Severity != "" && m.Severity != rating && cvss.Version(m.CVSS) == cvss.V40
}

// SeverityOf is the severity pages, lists and exports show: an override or a
// severity from before (Kept), else the vector's rating, else the stored
// severity.
func SeverityOf(m finding.Meta) string {
	if _, over := Override(m); over || Kept(m) {
		return m.Severity
	}
	return cvss.Derive(m.CVSS, m.Severity)
}

// CleanSeverityReason is a severity's reason as stored: LF line ends (a text
// box sends CRLF), nothing around it.
func CleanSeverityReason(s string) string {
	return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
}

// OverrideHash is the base of an override (as CVSSRowHashes gives it): of
// its severity and its reason.
func OverrideHash(sev, reason string) string {
	return BodyHash(sev + "\x00" + CleanSeverityReason(reason))
}

// SeverityHash identifies the severity for optimistic concurrency: an
// override with its reason, else the stored severity.
func SeverityHash(m finding.Meta) string {
	if _, over := Override(m); over {
		return OverrideHash(m.Severity, m.SeverityReason)
	}
	return BodyHash(m.Severity)
}

// ratingOf is the rating of a complete vector.
func ratingOf(v cvss.Vector) string {
	score, _ := cvss.Score(v)
	return cvss.Rating(score)
}

// severityAfter is the severity of m and its reason once ch is written with
// vector v (nil clears it). A severity ch does not name follows the vector,
// but an override stays while the rating it was set over does.
func severityAfter(m finding.Meta, v cvss.Vector, ch CVSSChange) (sev, reason string, err error) {
	if v == nil {
		return SeverityOf(m), "", nil
	}
	rating := ratingOf(v)
	if ch.Severity == nil {
		if was, over := Override(m); over && was == rating {
			return m.Severity, CleanSeverityReason(m.SeverityReason), nil
		}
		return rating, "", nil
	}
	sev, reason = *ch.Severity, CleanSeverityReason(ch.SeverityReason)
	switch {
	case sev == rating && reason != "":
		return "", "", fmt.Errorf("%w: severity %s is the CVSS rating; it takes no reason", ErrInvalidValue, sev)
	case sev != rating && reason == "":
		return "", "", fmt.Errorf("%w: severity %s needs a reason: the CVSS rating is %s", ErrInvalidValue, sev, rating)
	}
	return sev, reason, nil
}
