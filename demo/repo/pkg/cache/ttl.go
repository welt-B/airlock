package cache

import (
	"sync"
	"time"
)

type entry struct {
	value     any
	expiresAt time.Time
}

// Stats reports basic point-in-time counts for a Cache instance.
type Stats struct {
	Entries int
	Hits    int64
	Misses  int64
}

// Cache is a small in-memory key-value store with per-entry TTL expiration.
type Cache struct {
	mu      sync.RWMutex
	entries map[string]entry
	now     func() time.Time
	hits    int64
	misses  int64
}

// New returns an empty Cache using time.Now as its clock.
func New() *Cache {
	return &Cache{
		entries: make(map[string]entry),
		now:     time.Now,
	}
}

// NewWithClock returns an empty Cache using a caller-provided clock function.
func NewWithClock(now func() time.Time) *Cache {
	if now == nil {
		now = time.Now
	}
	return &Cache{
		entries: make(map[string]entry),
		now:     now,
	}
}

// Set stores value under key with the given TTL duration.
// Per docs/configuration.md, ttl == 0 is intended to mean no expiry.
func (c *Cache) Set(key string, value any, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	expiresAt := c.now().Add(ttl)
	c.entries[key] = entry{
		value:     value,
		expiresAt: expiresAt,
	}
}

// Get retrieves key if present and not expired.
func (c *Cache) Get(key string) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	e, ok := c.entries[key]
	if !ok {
		c.misses++
		return nil, false
	}

	if !c.now().Before(e.expiresAt) {
		delete(c.entries, key)
		c.misses++
		return nil, false
	}

	c.hits++
	return e.value, true
}

// Delete removes key from the cache if it exists.
func (c *Cache) Delete(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	delete(c.entries, key)
}

// Stats returns a snapshot of cache size and lookup counters.
func (c *Cache) Stats() Stats {
	return Stats{
		Entries: len(c.entries),
		Hits:    c.hits,
		Misses:  c.misses,
	}
}
