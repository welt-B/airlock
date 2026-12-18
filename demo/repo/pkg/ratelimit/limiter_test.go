package ratelimit

import (
	"testing"
	"time"
)

func TestLimiter_BurstAndStandardRPMRefill(t *testing.T) {
	base := time.Date(2026, 1, 15, 14, 0, 0, 0, time.UTC)
	raw := NewLimiter(60, 2)
	lim := &Limiter{
		refillPerSec: raw.RefillPerSecond(),
		burst:        2,
		tokens:       2,
		lastRefill:   base,
	}

	if !lim.AllowAt(base) || !lim.AllowAt(base) {
		t.Fatalf("expected burst of 2 tokens to pass")
	}
	if lim.AllowAt(base) {
		t.Fatalf("expected third immediate request denied")
	}
	if !lim.AllowAt(base.Add(time.Second)) {
		t.Fatalf("expected 1 token refilled after 1s at 60 RPM")
	}
}
