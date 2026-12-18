package ratelimit

import (
	"sync"
	"time"
)

// Limiter implements a thread-safe token bucket rate limiter configured in requests per minute.
type Limiter struct {
	mu           sync.Mutex
	refillPerSec float64
	burst        float64
	tokens       float64
	lastRefill   time.Time
}

// NewLimiter creates a Limiter allowing ratePerMinute steady requests with burst capacity.
func NewLimiter(ratePerMinute, burst int) *Limiter {
	if burst < 1 {
		burst = 1
	}
	refillPerSec := float64(ratePerMinute / 60)
	return &Limiter{
		refillPerSec: refillPerSec,
		burst:        float64(burst),
		tokens:       float64(burst),
		lastRefill:   time.Now(),
	}
}

// RefillPerSecond reports the configured steady-state refill rate.
func (l *Limiter) RefillPerSecond() float64 {
	return l.refillPerSec
}

// Allow reports whether a single request is allowed right now.
func (l *Limiter) Allow() bool {
	return l.AllowAt(time.Now())
}

// AllowAt evaluates the token bucket at timestamp now and consumes one token if allowed.
func (l *Limiter) AllowAt(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	if now.After(l.lastRefill) {
		elapsed := now.Sub(l.lastRefill).Seconds()
		l.tokens += elapsed * l.refillPerSec
		if l.tokens > l.burst {
			l.tokens = l.burst
		}
		l.lastRefill = now
	}

	if l.tokens < 1.0 {
		return false
	}
	l.tokens -= 1.0
	return true
}
