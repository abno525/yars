//go:build !unix

package main

// ownerOf cannot tell an owner where there are no uids.
func ownerOf(string) (int, bool) { return 0, false }
