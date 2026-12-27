package db

import (
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/secret"
)

// D24: AI usage sums by everyone first, then per user by calls; only calls
// since the given time count.
func TestAITotals(t *testing.T) {
	d, _ := open(t)
	now := time.Now()
	for _, u := range []AIUsage{
		{TS: at(now.Add(-time.Hour)), User: "alice", Purpose: "rule", Provider: "openai", Model: "m1", Rule: "acr", In: 100, Out: 10, MS: 800, OK: true},
		{TS: at(now.Add(-2 * time.Hour)), User: "bob", Purpose: "rule", Provider: "openai", Model: "m1", In: 50, Out: 5, OK: true},
		{TS: at(now.Add(-3 * time.Hour)), User: "alice", Purpose: "test", Provider: "openai", Model: "m1", In: 20, Out: 2},
		{TS: at(now.AddDate(0, 0, -40)), User: "carol", Purpose: "rule", Provider: "openai", Model: "m1", In: 9999, Out: 999, OK: true},
	} {
		if err := d.AddAIUsage(u); err != nil {
			t.Fatal(err)
		}
	}
	got, err := d.AITotals(now.AddDate(0, 0, -30))
	if err != nil {
		t.Fatal(err)
	}
	want := []AITotal{{User: "", Calls: 3, In: 170, Out: 17}, {User: "alice", Calls: 2, In: 120, Out: 12}, {User: "bob", Calls: 1, In: 50, Out: 5}}
	if len(got) != len(want) {
		t.Fatalf("totals %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("totals %+v, want %+v", got, want)
		}
	}
	// nothing since: one row, the total, all zero
	if got, _ := d.AITotals(now.Add(time.Hour)); len(got) != 1 || got[0] != (AITotal{}) {
		t.Fatalf("empty totals %+v", got)
	}
}

// The stored key is read only for the provider and address it was entered for,
// also when these are config.yaml's and the file changes. One stored without a
// note of what it is for goes with the settings it stands with.
func TestAIStoredKeyIsForItsAddress(t *testing.T) {
	const a, b = "https://a.example/v1", "https://b.example/v1"
	box, err := secret.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := box.Encrypt("the-key")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name           string
		conf           config.AIConfig
		provider, base string // saved on the page
		entered        string
		want           string
	}{
		{"the saved address", config.AIConfig{}, "openai", a, "openai " + a, "the-key"},
		{"another", config.AIConfig{}, "openai", b, "openai " + a, ""},
		{"another provider", config.AIConfig{}, "anthropic", a, "openai " + a, ""},
		{"off", config.AIConfig{}, "off", a, "openai " + a, "the-key"},
		{"off with another address", config.AIConfig{}, "off", b, "openai " + a, ""},
		{"config.yaml's", config.AIConfig{Provider: "openai", BaseURL: a + "/"}, "", "", "openai " + a, "the-key"},
		{"config.yaml changed", config.AIConfig{Provider: "openai", BaseURL: b}, "", "", "openai " + a, ""},
		{"no note", config.AIConfig{Provider: "openai", BaseURL: b}, "openai", a, "", "the-key"},
	} {
		d, _ := open(t)
		for k, v := range map[string]string{AIProviderKey: c.provider, AIBaseKey: c.base, AIKeyKey: enc, AIKeyForKey: c.entered} {
			if err := d.SetSetting(k, v); err != nil {
				t.Fatal(err)
			}
		}
		if _, key := d.AIStored(c.conf, func() (*secret.Box, error) { return box, nil }); key != c.want {
			t.Errorf("%s: key %q, want %q", c.name, key, c.want)
		}
	}
}

// D24: the retention's audit days prune AI usage too.
func TestPruneAIUsage(t *testing.T) {
	d, _ := open(t)
	now := time.Now()
	d.AddAIUsage(AIUsage{TS: at(now.AddDate(0, 0, -40)), Purpose: "rule", Provider: "openai", Model: "m1"})
	d.AddAIUsage(AIUsage{TS: at(now), Purpose: "rule", Provider: "openai", Model: "m1"})
	p, err := d.Prune(now, Retention{AuditDays: 30})
	if err != nil || p.AIUsage != 1 {
		t.Fatalf("pruned %+v %v", p, err)
	}
	if count(t, d, "ai_usage") != 1 {
		t.Fatal("the newer call was pruned")
	}
}
