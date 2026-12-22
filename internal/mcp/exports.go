package mcp

import (
	"github.com/abno525/yars/internal/config"
)

// Exports makes and sends reports as background jobs of an account (the web
// server's: the job shows on the account's Export page too). u is the account
// that calls, with the number of its token. A refusal is one Refuse made, or an
// error of the store.
type Exports interface {
	// Destinations is what an export of eng can go to: the built-in downloads,
	// then the configured destinations.
	Destinations(u config.User, eng string) ([]Destination, error)
	// Start queues a job that makes or sends the findings in the folders dirs,
	// and returns its ID.
	Start(u config.User, eng, dest string, dirs []string) (job string, err error)
	// Job is u's job of eng, "" its newest one; ok is false for none, one of
	// somebody else and one that expired.
	Job(u config.User, eng, job string) (j ExportJob, ok bool)
}

// kinds of a Destination
const (
	KindDownload = "download"
	KindSend     = "send"
)

// Destination is a place an export goes to. Statuses are those a finding must
// have (nil: any a finished finding has), Marks says that a finding that
// arrived is marked reported, Off that it takes nothing now.
type Destination struct {
	ID, Name, Kind string
	Statuses       []string
	Marks, Off     bool
}

// ExportJob is a job: queued, running, ready or failed. File and Size are the
// file it made ("" for none), Reason why it failed, Sent what became of each
// finding it sent to a destination.
type ExportJob struct {
	ID, State, File string
	Size            int64
	Reason          string
	Sent            []SentFinding
}

// SentFinding is one finding of a send: whether it arrived and was marked
// reported by it, its page or issue, and why it did not arrive.
type SentFinding struct {
	ID, URL, Error string
	OK, Marked     bool
}

// Refuse is a refusal of an Exports with its code (codeOf) and words.
func Refuse(code, msg string) error { return refuse(code, msg) }
