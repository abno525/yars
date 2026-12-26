package db

import (
	"errors"
	"testing"

	"github.com/abno525/yars/internal/config"
)

// An MCP account has no password and no admin flag, and never gets either. The
// rest of it is an account's.
func TestMCPAccount(t *testing.T) {
	d := openTest(t)
	for what, u := range map[string]config.User{
		"a password":             {Username: "bot", Role: "pentester", MCP: true, PasswordHash: "h"},
		"the admin flag":         {Username: "bot", Role: "pentester", MCP: true, IsAdmin: true},
		"a password to be reset": {Username: "bot", Role: "pentester", MCP: true, MustChange: true},
	} {
		if err := d.AddUser(u); !errors.Is(err, ErrMCPAccount) {
			t.Errorf("made with %s: %v", what, err)
		}
	}
	// the first account closes /setup, and nobody could sign in to this one
	bot := config.User{Username: "bot", Role: "pentester", MCP: true}
	if err := d.AddUser(bot); !errors.Is(err, ErrMCPFirst) {
		t.Fatalf("the first account: %v", err)
	}
	if err := d.AddUser(config.User{Username: "bob", Role: "pentester", PasswordHash: "h"}); err != nil {
		t.Fatal(err)
	}
	if err := d.AddUser(bot); err != nil {
		t.Fatal(err)
	}
	if u, _, _ := d.User("bob"); u.MCP {
		t.Error("bob is an MCP account")
	}
	for what, err := range map[string]error{
		"SetPassword":    d.SetPassword("bot", "h"),
		"ResetPassword":  d.ResetPassword("bot", "h"),
		"ChangePassword": d.ChangePassword("bot", "h"),
		"SetAdmin":       d.SetAdmin("bot", true),
	} {
		if !errors.Is(err, ErrMCPAccount) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if err := d.SetTwoFactor(bot, "enc", 0, nil, ""); !errors.Is(err, ErrAccountChanged) {
		t.Errorf("a second factor: %v", err)
	}
	u, ok, err := d.User("bot")
	if err != nil || !ok || !u.MCP || u.PasswordHash != "" || u.IsAdmin || u.MustChange {
		t.Fatalf("%+v %v", u, err)
	}
	if ok, err := d.StartSession("s", u); ok || err != nil {
		t.Errorf("a session: %v %v", ok, err)
	}
	for what, err := range map[string]error{
		"SetAdmin off": d.SetAdmin("bot", false),
		"SetRole":      d.SetRole("bot", "reviewer"),
		"SetDisabled":  d.SetDisabled("bot", true),
		"SetEmail":     d.SetEmail("bot", "bot@x.test"),
	} {
		if err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	if u, _, _ := d.User("bot"); u.Role != "reviewer" || !u.Disabled || !u.MCP {
		t.Errorf("%+v", u)
	}
}
