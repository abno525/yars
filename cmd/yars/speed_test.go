package main

import (
	"os"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// testHash is a bcrypt hash at the minimum cost. A login check reads the cost
// from the stored hash, so fixtures log in fast; production hashes stay at 12.
func testHash(t testing.TB, pw string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}

func TestMain(m *testing.M) {
	// never the developer's own default data folder (yars use, YARS_DATA)
	cfg, err := os.MkdirTemp("", "yars-xdg-")
	if err != nil {
		panic(err)
	}
	os.Setenv("XDG_CONFIG_HOME", cfg)
	os.Unsetenv("YARS_DATA")
	// nor the developer's git settings: a core.hooksPath there would run
	// their hooks in the tests, a credential helper keep their logins
	os.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	os.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	code := m.Run()
	os.RemoveAll(cfg)
	os.Exit(code)
}
