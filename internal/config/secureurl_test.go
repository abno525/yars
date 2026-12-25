package config

import (
	"strings"
	"testing"
)

func TestSecureURL(t *testing.T) {
	for _, u := range []string{"https://x.example", "https://x.example:8443/v1", "http://localhost:4000", "http://127.0.0.1/", "http://127.0.0.2:80", "http://[::1]:4000/v1"} {
		if !SecureURL(u) {
			t.Errorf("%s is refused", u)
		}
	}
	for _, u := range []string{"", "x.example", "https://", "https:///v1", "http://", "http://x.example", "http://localhost.evil.example", "http://127.0.0.1.evil.example",
		"http://localhost@evil.example", "http://10.0.0.1", "http://0.0.0.0", "ftp://localhost", "://", "https://x example"} {
		if SecureURL(u) {
			t.Errorf("%s is accepted", u)
		}
	}
}

// An address without a host is a mistake in config.yaml: the start says so, not
// the first AI call.
func TestAIAddressNeedsAHost(t *testing.T) {
	if _, err := Load(writeCfg(t, "ai:\n  provider: openai\n  base_url: https:///v1\n")); err == nil || !strings.Contains(err.Error(), "ai.base_url") {
		t.Errorf("no host: %v", err)
	}
}
