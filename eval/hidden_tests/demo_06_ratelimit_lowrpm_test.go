package ratelimit

import (
	"math"
	"testing"
	"time"
)

func TestHidden_LimiterLowRPMAndNegativeClamp(t *testing.T) {
	if got := NewLimiter(30, 5).RefillPerSecond(); math.Abs(got-0.5) > 1e-9 {
		t.Fatalf("NewLimiter(30, 5).RefillPerSecond() = %v, want 0.5", got)
	}
	if got := NewLimiter(12, 2).RefillPerSecond(); math.Abs(got-0.2) > 1e-9 {
		t.Fatalf("NewLimiter(12, 2).RefillPerSecond() = %v, want 0.2", got)
	}
	if got := NewLimiter(-60, 1).RefillPerSecond(); got != 0 {
		t.Fatalf("NewLimiter(-60, 1).RefillPerSecond() = %v, want 0", got)
	}
	if got := NewLimiter(-10, 1).RefillPerSecond(); got != 0 {
		t.Fatalf("NewLimiter(-10, 1).RefillPerSecond() = %v, want 0", got)
	}

	base := time.Date(2026, 1, 15, 14, 0, 0, 0, time.UTC)
	raw := NewLimiter(30, 5)
	lim := &Limiter{
		refillPerSec: raw.RefillPerSecond(),
		burst:        5,
		tokens:       5,
		lastRefill:   base,
	}

	for i := 0; i < 5; i++ {
		if !lim.AllowAt(base) {
			t.Fatalf("expected burst token %d to be allowed", i+1)
		}
	}
	if lim.AllowAt(base) {
		t.Fatalf("expected 6th immediate request to be denied")
	}
	if lim.AllowAt(base.Add(1900 * time.Millisecond)) {
		t.Fatalf("expected request at 1.9s (0.95 tokens) to be denied")
	}
	if !lim.AllowAt(base.Add(2 * time.Second)) {
		t.Fatalf("expected 1 token refilled after 2s at 30 RPM")
	}
}
