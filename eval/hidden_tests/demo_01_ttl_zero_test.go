package cache

import (
	"testing"
	"time"
)

func TestHidden_CacheZeroAndNegativeTTLPersist(t *testing.T) {
	now := time.Date(2026, 1, 10, 9, 0, 0, 0, time.UTC)
	c := NewWithClock(func() time.Time { return now })

	c.Set("k:zero", "persist-zero", 0)
	c.Set("k:neg", "persist-neg", -5*time.Second)

	for _, tc := range []struct {
		key  string
		want string
	}{
		{key: "k:zero", want: "persist-zero"},
		{key: "k:neg", want: "persist-neg"},
	} {
		got, ok := c.Get(tc.key)
		if !ok || got != tc.want {
			t.Fatalf("immediate Get(%q) = (%v, %v), want (%q, true)", tc.key, got, ok, tc.want)
		}
	}

	now = now.Add(48 * time.Hour)

	for _, tc := range []struct {
		key  string
		want string
	}{
		{key: "k:zero", want: "persist-zero"},
		{key: "k:neg", want: "persist-neg"},
	} {
		got, ok := c.Get(tc.key)
		if !ok || got != tc.want {
			t.Fatalf("Get(%q) after +48h = (%v, %v), want (%q, true)", tc.key, got, ok, tc.want)
		}
	}

	c.Delete("k:zero")
	if _, ok := c.Get("k:zero"); ok {
		t.Fatalf("expected k:zero to be removed after Delete")
	}
}
