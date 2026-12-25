package workflow

import (
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
)

// Short forms for the tests of the standard workflow. They are not in the
// package: a caller there would be wrong in a simple data folder.

func Target(a Action) (from []string, to string) { return Flow{}.Target(a) }

func Check(u config.User, m finding.Meta, a Action) error { return Flow{}.Check(u, m, a) }

func Queues(u config.User) []Inbox { return Flow{}.Queues(u) }

func BulkOptions(u config.User) []BulkOption { return Flow{}.BulkOptions(u) }

func BulkAssign(u config.User) bool { return Flow{}.BulkAssign(u) }

func BulkPick(u config.User, m finding.Meta) bool { return Flow{}.BulkPick(u, m) }

func BulkCheck(u config.User, m finding.Meta, a Action) error { return Flow{}.BulkCheck(u, m, a) }
