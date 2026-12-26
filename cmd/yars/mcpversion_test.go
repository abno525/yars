package main

import (
	"os"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
)

// The MCP server of yars serve names the build's version, as yars version
// prints it.
func TestMCPNamesBuildVersion(t *testing.T) {
	old := version
	defer func() { version = old }()
	version = "v1.2.3"
	if s := mcpServer(nil, nil, nil, config.Config{}, nil); s.Version != "v1.2.3" {
		t.Fatalf("the MCP server's version: %q", s.Version)
	}
	if serve, err := os.ReadFile("serve.go"); err != nil || !strings.Contains(string(serve), "mcpServer(") {
		t.Fatalf("serve.go does not call mcpServer (%v)", err)
	}
}
