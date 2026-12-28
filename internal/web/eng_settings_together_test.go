package web

import (
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"
)

// Two people save two fields of an engagement's Settings at the same moment:
// both are kept, since a save writes its own fields into the engagement as it
// is then.
func TestEngagementSettingsTogether(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	was, err := st.Engagement("acme")
	if err != nil {
		t.Fatal(err)
	}
	form := editorForm(between(e.do(t, "dora", "GET", "/e/acme/settings", nil, nil).Body.String(), `name="name_was"`, "</form>"))
	form.Set("name_was", was.Name)
	unlock := st.LockEngagement("acme")
	var wg sync.WaitGroup
	for _, v := range []url.Values{with(form, "client", "New Client Ltd"), with(form, "end", "2027-02-01"), with(form, "risk", "high")} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if rec := e.do(t, "dora", "POST", "/e/acme/settings", v, nil); rec.Code != http.StatusSeeOther {
				t.Errorf("save %d: %s", rec.Code, between(rec.Body.String(), `class="pstate error"`, "</span>"))
			}
		}()
	}
	time.Sleep(300 * time.Millisecond) // all three have read the engagement and wait for the lock
	unlock()
	wg.Wait()
	now, err := st.Engagement("acme")
	if err != nil {
		t.Fatal(err)
	}
	if now.Client != "New Client Ltd" || now.End != "2027-02-01" || now.Risk != "high" || now.Name != was.Name || now.Start != was.Start {
		t.Errorf("after three saves: %+v", now)
	}
}
