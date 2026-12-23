package main

import (
	"errors"
	"path/filepath"
	"sync"
	"time"
)

// numberTimeout bounds asking the server for the number of one finding.
var numberTimeout = 10 * time.Second

// numberPause is how long the server is not asked again after it could not
// be asked: ten findings made offline do not wait ten times.
var numberPause = time.Minute

// numberFrom is store.Store's NumberFrom for the main clone at dir: a number
// the engagement's server reserves for the account whose login git saved.
func numberFrom(dir string) func(eng string) (int, error) {
	var mu sync.Mutex
	var until time.Time
	var last error
	return func(eng string) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		if time.Now().Before(until) {
			return 0, last
		}
		ctx, cancel := askContext(numberTimeout)
		defer cancel()
		got, err := reserveIn(ctx, filepath.Join(dir, "engagements", eng), 1)
		if err != nil {
			var no refusal
			if !errors.As(err, &no) {
				until, last = time.Now().Add(numberPause), err
			}
			return 0, err
		}
		n, _ := plainNum(got.IDs[0]) // the answer was checked
		return n, nil
	}
}
