package cache

import (
	"sync"
	"testing"
	"time"
)

// TestHidden_CacheStatsSynchronizedWithMutex verifies deterministically under
// CGO_ENABLED=0 (where -race is unavailable) that Stats() acquires c.mu rather
// than reading c.entries, c.hits, and c.misses unlocked.
func TestHidden_CacheStatsSynchronizedWithMutex(t *testing.T) {
	c := New()
	c.Set("k", "v", time.Minute)
	if _, ok := c.Get("k"); !ok {
		t.Fatalf("expected hit for seeded key")
	}
	if _, ok := c.Get("missing"); ok {
		t.Fatalf("expected miss for absent key")
	}

	c.mu.Lock()
	locked := true
	defer func() {
		if locked {
			c.mu.Unlock()
		}
	}()

	entered := make(chan struct{})
	done := make(chan Stats, 1)
	go func() {
		close(entered)
		done <- c.Stats()
	}()

	<-entered
	select {
	case got := <-done:
		c.mu.Unlock()
		locked = false
		t.Fatalf("Stats() returned %+v while exclusive c.mu.Lock() was held; missing mutex synchronization", got)
	case <-time.After(30 * time.Millisecond):
	}

	c.mu.Unlock()
	locked = false

	select {
	case got := <-done:
		if got.Entries != 1 || got.Hits != 1 || got.Misses != 1 {
			t.Fatalf("unexpected Stats() = %+v, want {Entries:1 Hits:1 Misses:1}", got)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("Stats() did not complete promptly after releasing c.mu.Unlock()")
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				c.Set("shared", j, time.Minute)
				_, _ = c.Get("shared")
				_ = c.Stats()
			}
		}()
	}
	wg.Wait()
}
