package policy

import "github.com/abno525/yars/internal/cvss/cvsstest"

// These tests leave goroutines behind: CVSS 4.0 is open for all of them.
func init() { cvsstest.Init() }
