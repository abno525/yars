package web

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"

	"github.com/abno525/yars/internal/export"
)

// exportKeep is how long a finished file waits for its download.
const exportKeep = 10 * time.Minute

// exportUserMax is how many bytes of finished files one user may have
// waiting (one file is at most 100 MiB, export's own limit).
const exportUserMax = 256 << 20

// exportSweepEvery is how often expired files are dropped.
const exportSweepEvery = time.Minute

// exportCache keeps finished files for exportKeep so the result page can
// offer the download, and the reports made in the background (jobs) from their
// press to that download. Only the exporting user may fetch a file or see a
// job, and only under the engagement it was made in. A user's files are
// capped in bytes (the oldest go first), and expired ones are dropped by
// sweep, which the server runs on a timer. A job queued or running neither
// expires nor counts against the cap; once it ends, its file or its failure
// is kept for exportKeep.
type exportCache struct {
	mu      sync.Mutex
	items   map[string]cachedExport
	seq     uint64           // counts puts: the order of a user's files
	now     func() time.Time // tests; nil = time.Now
	max     int64            // tests; 0 = exportUserMax
	jobsMax int              // tests; 0 = exportJobsMax
	every   time.Duration    // tests; 0 = exportSweepEvery
}

type cachedExport struct {
	madeFile
	user, eng string
	exp       time.Time
	seq       uint64
	// state is ready for a file; a job is queued, running, ready or failed.
	// name is what the job's slot shows, reason why it failed, and ticks what
	// it was pressed with when that is too much for an address
	state, name, reason string
	job                 bool
	ticks               ticks
}

// pending: a job still queued or running (no file yet, no expiry).
func (it cachedExport) pending() bool { return it.state == jobQueued || it.state == jobRunning }

func (c *exportCache) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// sweepLocked drops the expired files and ended jobs; the caller holds the
// lock.
func (c *exportCache) sweepLocked() {
	now := c.clock()
	for k, v := range c.items {
		if !v.pending() && now.After(v.exp) {
			delete(c.items, k)
		}
	}
}

// sweep drops the expired files.
func (c *exportCache) sweep() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweepLocked()
}

// dropIssued drops the files kept of eng's issued version v, whoever issued it.
func (c *exportCache) dropIssued(eng, v string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, it := range c.items {
		if it.eng == eng && it.issued == v {
			delete(c.items, k)
		}
	}
}

// put keeps f for user under eng and returns its token. When the user's
// files are over the cap, their oldest are dropped; the new one always
// stays, since its send has happened.
func (c *exportCache) put(user, eng string, f madeFile) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	tok := c.addLocked(cachedExport{madeFile: f, user: user, eng: eng, exp: c.clock().Add(exportKeep), state: jobReady})
	c.capLocked(user, tok)
	return tok
}

// addLocked keeps it under a new token (after a sweep); the caller holds the
// lock.
func (c *exportCache) addLocked(it cachedExport) string {
	b := make([]byte, 16)
	rand.Read(b)
	tok := hex.EncodeToString(b)
	if c.items == nil {
		c.items = map[string]cachedExport{}
	}
	c.sweepLocked()
	c.seq++
	it.seq = c.seq
	c.items[tok] = it
	return tok
}

// capLocked drops user's oldest files while their bytes are over the cap,
// never keep and never a job still pending; the caller holds the lock.
func (c *exportCache) capLocked(user, keep string) {
	max := c.max
	if max <= 0 {
		max = exportUserMax
	}
	for {
		var total int64
		oldest := ""
		for k, v := range c.items {
			if v.user != user {
				continue
			}
			total += int64(len(v.Data))
			if k != keep && !v.pending() && (oldest == "" || v.seq < c.items[oldest].seq) {
				oldest = k
			}
		}
		if total <= max || oldest == "" {
			return
		}
		delete(c.items, oldest)
	}
}

// get is the file tok names, for the user who made it and under the
// engagement it was made in; anything else (another user, another
// engagement, expired, unknown, a job without its file, a send to a service) is
// not found, all alike.
func (c *exportCache) get(user, eng, tok string) (export.Result, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	it, ok := c.items[tok]
	if !ok || it.user != user || it.eng != eng || it.state != jobReady || it.sent != nil || c.clock().After(it.exp) {
		return export.Result{}, false
	}
	return it.Result, true
}

// files is the tokens of the files user can fetch under eng, by their rows in
// the export history.
func (c *exportCache) files(user, eng string) map[int64]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	toks := map[int64]string{}
	for tok, it := range c.items {
		if it.row != 0 && it.user == user && it.eng == eng && it.state == jobReady && it.sent == nil && !c.clock().After(it.exp) {
			toks[it.row] = tok
		}
	}
	return toks
}

// len is the number of files kept, expired ones not yet swept included.
func (c *exportCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}

// bytes is how much user's files hold.
func (c *exportCache) bytes(user string) int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	var n int64
	for _, v := range c.items {
		if v.user == user {
			n += int64(len(v.Data))
		}
	}
	return n
}

// keepExport caches a finished file for its download and starts the sweep
// worker with the first one (startSweep; a job starts it too).
func (s *Server) keepExport(user, eng string, f madeFile) string {
	s.startSweep()
	return s.exports.put(user, eng, f)
}

// startSweep starts the export cache's sweep worker (once; it ends on Close
// and holds only the cache while it waits).
func (s *Server) startSweep() {
	s.sweepOnce.Do(func() {
		stop, c := s.stop, &s.exports
		every := c.every
		if every <= 0 {
			every = exportSweepEvery
		}
		go func() {
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				select {
				case <-stop:
					return
				case <-t.C:
					c.sweep()
				}
			}
		}()
	})
}
