package store

import (
	"errors"
	"maps"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/workflow"
)

// Only the admin flag counts, not the role. A save without a new key keeps the
// stored one, an empty value takes its setting out, and each save is one line
// of the audit log, which holds the key's ending only.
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
	full := AISettings{Provider: "openai", BaseURL: "https://api.example.com/v1", Model: "m1", PriceIn: "3", PriceOut: "15", Limit: "20", KeyEnc: "sealed", KeyEnding: "…3f2a"}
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
		{full, map[string]string{"ai.provider": "openai", "ai.base_url": "https://api.example.com/v1", "ai.model": "m1", "ai.price_in": "3", "ai.price_out": "15", "ai.limit": "20", "ai.key": "sealed"},
			"openai m1 key …3f2a price 3/15 limit 20"},
		{AISettings{Provider: "openai", Model: "m2"}, map[string]string{"ai.provider": "openai", "ai.model": "m2", "ai.key": "sealed"}, "openai m2"},
		{AISettings{Provider: "off"}, map[string]string{"ai.provider": "off", "ai.key": "sealed"}, "off"},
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
