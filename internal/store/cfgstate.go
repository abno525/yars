package store

import (
	"sync"

	"github.com/abno525/yars/internal/config"
)

// cfgState is the running configuration and who is told of a new one.
type cfgState struct {
	// apply orders configurations: each is set and handed to every
	// subscriber before the next. Taken before the main repo's lock, never
	// under it.
	apply sync.Mutex
	mu    sync.RWMutex  // cur and subs; never held while a subscriber runs
	cur   config.Config // read through Config()
	subs  []func(config.Config)
	// workflowKey is config.yaml's workflow key as New was given it: fixed
	// by yars init, so applyConfig keeps it whatever a later config says
	workflowKey string
}

func (c *cfgState) get() config.Config {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cur
}

// set makes v the configuration and returns who is to be told of it.
func (c *cfgState) set(v config.Config) []func(config.Config) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cur = v
	return c.subs
}

func (c *cfgState) subscribe(fn func(config.Config)) {
	c.mu.Lock()
	c.subs = append(c.subs, fn)
	c.mu.Unlock()
}
