package main

// A per-token request limit for the API, so one leaked or runaway token cannot
// hammer the agent (and the database behind it) while other tokens keep working.
// It is a plain token bucket, kept in memory: a restart resets it, which is fine.

import (
	"sync"
	"time"
)

// rateLimiter hands out at most rate tokens per second, with a burst allowance.
type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*rateBucket
	rate    float64 // tokens per second
	burst   float64
	lastGC  time.Time
}

type rateBucket struct {
	tokens float64
	last   time.Time
}

// allow reports whether key may make one more request now, and counts it if so.
func (l *rateLimiter) allow(key string) bool {
	if l == nil || (l.rate == 0 && l.burst == 0) {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.buckets == nil {
		l.buckets = map[string]*rateBucket{}
	}
	// Forget idle buckets now and then, so many short-lived tokens cannot grow the map.
	if len(l.buckets) > 1000 && now.Sub(l.lastGC) > time.Minute {
		for k, b := range l.buckets {
			if now.Sub(b.last) > 10*time.Minute {
				delete(l.buckets, k)
			}
		}
		l.lastGC = now
	}
	b := l.buckets[key]
	if b == nil {
		b = &rateBucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens = min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// defaultAPILimiter allows a comfortable burst for scripts, then a steady rate.
func defaultAPILimiter() *rateLimiter {
	return &rateLimiter{rate: 10, burst: 120} // 10 requests a second, bursts of 120
}
