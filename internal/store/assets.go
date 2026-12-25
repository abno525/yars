package store

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// EventMove is the chat event of a finding that came from another engagement.
// It has no text: not everybody who reads it may know that engagement.
const EventMove = "move"

// AssetsHash identifies the asset list for optimistic concurrency. A row's
// result counts when it has one: a list without results keeps the hash it had
// before there were any.
func AssetsHash(m finding.Meta) string {
	var b strings.Builder
	for _, a := range m.Assets {
		b.WriteString(a.Host + "\x00" + a.URL + "\x00" + a.Port + "\x00" + a.Note)
		if a.Result != "" {
			b.WriteString("\x00" + a.Result)
		}
		b.WriteString("\x01")
	}
	return BodyHash(b.String())
}

// withoutResults is rows without their retest results; had: one had any.
func withoutResults(rows []finding.Asset) (out []finding.Asset, had bool) {
	out = slices.Clone(rows)
	for i := range out {
		had = had || out[i].Result != ""
		out[i].Result = ""
	}
	return out, had
}

// CleanAssets trims the rows, drops empty ones (one with nothing but a result
// too) and checks the rest: a host or URL is required, a port is 1–65535, a
// URL has a scheme and host, a result is one of workflow.RetestResults, and no
// field spans lines.
func CleanAssets(list []finding.Asset) ([]finding.Asset, error) {
	var out []finding.Asset
	for i, a := range list {
		a = finding.Asset{Host: strings.TrimSpace(a.Host), URL: strings.TrimSpace(a.URL), Port: strings.TrimSpace(a.Port), Note: strings.TrimSpace(a.Note), Result: strings.TrimSpace(a.Result)}
		if a == (finding.Asset{Result: a.Result}) {
			continue
		}
		bad := func(why string) error { return fmt.Errorf("%w: asset %d: %s", ErrInvalidValue, i+1, why) }
		for _, v := range []string{a.Host, a.URL, a.Port, a.Note} {
			if strings.ContainsAny(v, "\r\n") || len(v) > 2000 {
				return nil, bad("one line, at most 2000 characters")
			}
		}
		if a.Host == "" && a.URL == "" {
			return nil, bad("a host or URL is required")
		}
		if a.Port != "" {
			if n, err := strconv.Atoi(a.Port); err != nil || n < 1 || n > 65535 {
				return nil, bad("port must be 1–65535")
			}
		}
		if a.URL != "" {
			if u, err := url.Parse(a.URL); err != nil || u.Scheme == "" || u.Host == "" {
				return nil, bad("URL needs a scheme and host")
			}
		}
		if a.Outcome() != a.Result {
			return nil, bad("retest result must be " + workflow.RetestResultsText())
		}
		out = append(out, a)
	}
	return out, nil
}

// UpdateAssets replaces the finding's asset list. A non-empty base must
// match AssetsHash of the current list, else ErrConflict.
func (s *Store) UpdateAssets(engID, dir string, list []finding.Asset, base string, a Actor) error {
	return s.editPart(engID, dir, AssetsEdit{Rows: list, Base: base}, a)
}
