package db

import (
	"slices"
	"testing"
)

// A webhook stored before engagement lists keeps every engagement and the
// full payload; one added now has what it is given, and a zero value takes
// no engagement and gets the metadata. The step can run again on a database
// that has the columns.
func TestWebhookScopeColumns(t *testing.T) {
	d := openTest(t)
	old, err := d.AddWebhook(Webhook{URL: "https://hooks.example/old", Events: []string{"chat.posted"}, SecretEnc: "e", Enabled: true, AllEngs: true, Full: true})
	if err != nil {
		t.Fatal(err)
	}
	listed, _ := d.AddWebhook(Webhook{URL: "https://hooks.example/list", Events: []string{"chat.posted"}, SecretEnc: "e", Enabled: true, Engs: []string{"acme"}})
	bare, _ := d.AddWebhook(Webhook{URL: "https://hooks.example/bare", Events: []string{"chat.posted"}, SecretEnc: "e", Enabled: true})
	ids := func(eng string) []int64 {
		t.Helper()
		l, err := d.HooksFor("chat.posted", eng)
		if err != nil {
			t.Fatal(err)
		}
		var out []int64
		for _, h := range l {
			out = append(out, h.ID)
		}
		return out
	}
	if got := ids("acme"); !slices.Equal(got, []int64{old, listed}) {
		t.Fatalf("acme %v", got)
	}
	if got := ids("beta"); !slices.Equal(got, []int64{old}) {
		t.Fatalf("beta %v", got)
	}
	if got := ids(""); !slices.Equal(got, []int64{old}) {
		t.Fatalf("no engagement %v", got)
	}
	if h, _, _ := d.WebhookByID(bare); h.AllEngs || len(h.Engs) != 0 || h.Full || h.Takes("acme") {
		t.Fatalf("zero value %+v", h)
	}
	h, _, _ := d.WebhookByID(listed)
	h.Engs, h.Full = []string{"beta", "gamma"}, true
	if err := d.UpdateWebhook(h); err != nil {
		t.Fatal(err)
	}
	if h, _, _ := d.WebhookByID(listed); h.AllEngs || !slices.Equal(h.Engs, []string{"beta", "gamma"}) || !h.Full {
		t.Fatalf("updated %+v", h)
	}

	// a database from before: the columns are gone, the step adds them
	for _, c := range []string{"all_engs", "engs", "full_payload"} {
		if _, err := d.Exec("ALTER TABLE webhooks DROP COLUMN " + c); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		rerun(t, d, "038-webhook-scope")
		for _, id := range []int64{old, listed, bare} {
			h, ok, err := d.WebhookByID(id)
			if err != nil || !ok || !h.AllEngs || len(h.Engs) != 0 || !h.Full {
				t.Fatalf("after the upgrade %+v %v", h, err)
			}
		}
	}
}
