package store

import (
	"errors"
	"maps"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// Only the admin flag counts, not the role. A save without a new key keeps the
// stored one for the provider and address it is for, an empty value takes its
// setting out, and each save is one line of the audit log, which names the
// address and of the key its ending only.
func TestSetAI(t *testing.T) {
	s, _ := newStore(t)
	now := func() map[string]string {
		t.Helper()
		m, err := s.DB().Settings("ai.")
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	const base = "https://api.example.com/v1"
	full := AISettings{Provider: "openai", BaseURL: base, Model: "m1", PriceIn: "3", PriceOut: "15", Limit: "20", KeyEnc: "sealed", KeyEnding: "…3f2a"}
	for _, u := range []config.User{uAlice, uBob, uDora} {
		var denied *workflow.Denied
		if err := s.SetAI(full, u); !errors.As(err, &denied) || len(now()) != 0 {
			t.Errorf("%s: %v, %d settings", u.Role, err, len(now()))
		}
	}
	for _, c := range []struct {
		in     AISettings
		want   map[string]string
		detail string
	}{
		{full, map[string]string{"ai.provider": "openai", "ai.base_url": base, "ai.model": "m1", "ai.price_in": "3", "ai.price_out": "15", "ai.limit": "20", "ai.key": "sealed", "ai.key_for": "openai " + base},
			"openai " + base + " m1 key …3f2a price 3/15 limit 20"},
		{AISettings{Provider: "openai", BaseURL: base, Model: "m2"}, map[string]string{"ai.provider": "openai", "ai.base_url": base, "ai.model": "m2", "ai.key": "sealed", "ai.key_for": "openai " + base},
			"openai " + base + " m2"},
		{AISettings{Provider: "off"}, map[string]string{"ai.provider": "off", "ai.key": "sealed", "ai.key_for": "openai " + base}, "off"},
		{AISettings{Provider: "openai", BaseURL: base}, map[string]string{"ai.provider": "openai", "ai.base_url": base, "ai.key": "sealed", "ai.key_for": "openai " + base}, "openai " + base},
		{AISettings{Provider: "openai", Model: "m2"}, map[string]string{"ai.provider": "openai", "ai.model": "m2"}, "openai m2 key removed"},
		// an address can hold a login: the audit log has none of it
		{AISettings{Provider: "openai", BaseURL: "https://u:pw@api.example.com/v1?k=v"}, map[string]string{"ai.provider": "openai", "ai.base_url": "https://u:pw@api.example.com/v1?k=v"}, "openai " + base},
	} {
		if err := s.SetAI(c.in, uAdmin); err != nil {
			t.Fatal(err)
		}
		if got := now(); !maps.Equal(got, c.want) {
			t.Errorf("%s: %v", c.detail, got)
		}
		if l, err := s.DB().AuditLog(1); err != nil || len(l) != 1 || l[0].Actor != uAdmin.Username || l[0].Action != "settings.ai" || l[0].Detail != c.detail {
			t.Errorf("audit %+v %v, want %s", l, err, c.detail)
		}
	}
	if err := New(s.repo, config.Default(), nil).SetAI(full, uAdmin); !errors.Is(err, ErrNoDB) {
		t.Errorf("without a database: %v", err)
	}
}

// A key stored before it was kept what it is for belongs to the settings it
// stands with, and the first save writes that down. One that stands with Off
// goes on for the address there; without an address nobody can say whose it is.
func TestSetAIWithAnOlderKey(t *testing.T) {
	const base = "https://api.example.com/v1"
	for _, c := range []struct {
		name      string
		was, save [2]string // provider and address
		kept      string    // what the key is for then, "" = there is none
	}{
		{"the same", [2]string{"openai", base}, [2]string{"openai", base}, "openai " + base},
		{"another address", [2]string{"openai", base}, [2]string{"openai", "https://other.example.com"}, ""},
		{"turned off", [2]string{"openai", base}, [2]string{"off", base}, "openai " + base},
		{"on with the address", [2]string{"off", base}, [2]string{"openai", base}, "openai " + base},
		{"on with another address", [2]string{"off", base}, [2]string{"openai", ""}, ""},
		{"on without an address", [2]string{"off", ""}, [2]string{"openai", ""}, ""},
	} {
		s, _ := newStore(t)
		for k, v := range map[string]string{db.AIProviderKey: c.was[0], db.AIBaseKey: c.was[1], db.AIKeyKey: "sealed"} {
			if err := s.DB().SetSetting(k, v); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.SetAI(AISettings{Provider: c.save[0], BaseURL: c.save[1]}, uAdmin); err != nil {
			t.Fatal(err)
		}
		m, err := s.DB().Settings("ai.")
		if err != nil || m[db.AIKeyForKey] != c.kept || (m[db.AIKeyKey] == "sealed") != (c.kept != "") {
			t.Errorf("%s: %v %v, want the key for %q", c.name, m, err, c.kept)
		}
	}
}
