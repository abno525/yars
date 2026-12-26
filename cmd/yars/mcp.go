package main

import (
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/mcp"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/store"
)

// mcpServer is the MCP server of yars serve, naming the build's version.
func mcpServer(st *store.Store, ix *index.Index, eng *rules.Engine, cfg config.Config, users func() []config.User) *mcp.Server {
	return &mcp.Server{Store: st, Index: ix, Rules: eng, Cfg: cfg, Users: users, Version: buildVersion()}
}
