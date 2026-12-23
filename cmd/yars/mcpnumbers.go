package main

import (
	"errors"
	"path/filepath"
	"sync"
	"time"
)

// numberTimeout bounds asking the server for the number of one finding.
var numberTimeout = 10 * time.Second

// numberPause is how long an engagement's server is not asked again after it
// gave no answer, or none yars can read: ten findings made offline do not
// wait ten times.
var numberPause = time.Minute

// numberFrom is store.Store's NumberFrom for the main clone at dir: a number
// the engagement's server reserves for the account whose login git saved.
func numberFrom(dir string) func(eng string) (int, error) {
	type pause struct {
		until time.Time
		err   error
	}
	var mu sync.Mutex
	paused := map[string]pause{} // by engagement: each has an origin and a login of its own
	return func(eng string) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		if p := paused[eng]; time.Now().Before(p.until) {
			return 0, p.err
		}
		ctx, cancel := askContext(numberTimeout)
		defer cancel()
		got, err := reserveIn(ctx, filepath.Join(dir, "engagements", eng), 1)
		if err != nil {
			var na *notAsked
			if errors.As(err, &na) || errors.Is(err, errBadAnswer) {
				paused[eng] = pause{time.Now().Add(numberPause), err}
			}
			return 0, err
		}
		n, _ := plainNum(got.IDs[0]) // the answer was checked
		return n, nil
	}
}
