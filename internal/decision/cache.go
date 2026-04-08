package decision

import (
	"net/netip"
	"sync"
	"time"
)

type verdict struct {
	allow bool
	exp   int64
}

type Cache struct {
	ttl   time.Duration
	mu    sync.RWMutex
	store map[netip.Addr]verdict
}

func NewCache(ttl time.Duration) *Cache {
	return &Cache{ttl: ttl, store: make(map[netip.Addr]verdict, 1024)}
}

func (c *Cache) Get(a netip.Addr, now int64) (bool, bool) { // verdict, in cache
	c.mu.RLock()
	v, ok := c.store[a]
	c.mu.RUnlock()
	if !ok || v.exp < now {
		return false, false
	}
	return v.allow, true
}

func (c *Cache) Set(a netip.Addr, allow bool, now int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.store[a] = verdict{allow: allow, exp: now + c.ttl.Nanoseconds()}
}

func (c *Cache) Cleanup(now int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for addr, v := range c.store {
		if v.exp < now {
			delete(c.store, addr)
		}
	}
}

func (c *Cache) CleanupPeriodic(interval time.Duration) {
	ticker := time.NewTicker(interval)
	go func() {
		for range ticker.C {
			c.Cleanup(time.Now().UnixNano())
		}
	}()
}
