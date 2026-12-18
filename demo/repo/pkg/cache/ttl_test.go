package cache

import (
	"testing"
	"time"
)

func TestCache_SetGetAndExpire(t *testing.T) {
	now := time.Date(2026, 1, 10, 9, 0, 0, 0, time.UTC)
	c := NewWithClock(func() time.Time { return now })

	c.Set("order:1", "pending", 30*time.Second)

	got, ok := c.Get("order:1")
	if !ok || got != "pending" {
		t.Fatalf("expected hit pending, got (%v, %v)", got, ok)
	}

	now = now.Add(31 * time.Second)
	if _, ok := c.Get("order:1"); ok {
		t.Fatalf("expected order:1 to expire after TTL")
	}

	st := c.Stats()
	if st.Hits != 1 || st.Misses != 1 || st.Entries != 0 {
		t.Fatalf("unexpected stats: %+v", st)
	}
}

func TestCache_Delete(t *testing.T) {
	c := New()
	c.Set("k", "v", time.Minute)
	c.Delete("k")
	if _, ok := c.Get("k"); ok {
		t.Fatalf("expected miss after delete")
	}
}
