package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
)

// archivedAt archives an engagement unless it is archived, and is the time
// the page of its deletion carries.
func (e *env) archivedAt(t *testing.T, id string) string {
	t.Helper()
	st := e.srv.Store
	m, err := st.EngMeta(id)
	if err == nil && !m.Archived {
		if err = st.Archive(id, wDora); err == nil {
			m, err = st.EngMeta(id)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	return m.ArchivedAt
}

// deleteEng deletes an engagement as dora, past the website.
func (e *env) deleteEng(t *testing.T, id string) {
	t.Helper()
	if err := e.srv.Store.DeleteEngagement(id, e.archivedAt(t, id), func() (config.User, error) { return wDora, nil }); err != nil {
		t.Fatal(err)
	}
}

// The ID of a deleted engagement is refused as one in use is, under its field.
func TestNewEngagementDeletedID(t *testing.T) {
	e := setup(t)
	e.deleteEng(t, "acme")
	rec := e.do(t, "dora", "POST", "/engagements/new", url.Values{"id": {"acme"}, "name": {"Again"}}, nil)
	b := rec.Body.String()
	if rec.Code != http.StatusBadRequest || !strings.Contains(b, "ID already used") || !strings.Contains(b, `value="acme"`) || !strings.Contains(b, `value="Again"`) {
		t.Fatalf("%d:\n%s", rec.Code, b)
	}
	// with another field wrong too, both are said at once
	rec = e.do(t, "dora", "POST", "/engagements/new", url.Values{"id": {"acme"}}, nil)
	wantAll(t, "both fields", rec.Body.String(), "ID already used", "Required")
	if ids, err := e.srv.Store.EngagementIDs(); err != nil || len(ids) != 0 {
		t.Fatalf("made %v %v", ids, err)
	}
}
