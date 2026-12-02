// Package ratelimit provides a fixed-window rate limiter for stopping
// denial-of-service attacks, keyed by an arbitrary string such as a client IP
// address.
package ratelimit

import (
	"sync"
	"time"

	"github.com/shoenig/lang"
)

// maxBuckets is the number of distinct keys to keep track of before sweeping
// the expired entries.
const maxBuckets = 4096

// Limiter enforces a fixed-window rate limit keyed by some string, typically
// an IP address.
type Limiter struct {
	limit  int
	window time.Duration
	now    func() time.Time

	lock    *sync.Mutex
	buckets map[string]*bucket
}

// bucket counts the attempts observed within a single fixed window
type bucket struct {
	count int
	start time.Time
}

// New returns a Limiter permitting at most limit attempts per window.
func New(limit int, window time.Duration) *Limiter {
	return &Limiter{
		limit:   limit,
		window:  window,
		now:     time.Now,
		lock:    new(sync.Mutex),
		buckets: make(map[string]*bucket),
	}
}

// Allow records an attempt for key and reports whether that attempt is within
// the limit for the current window.
func (l *Limiter) Allow(key string) bool {
	now := l.now()

	return lang.CriticalGet(l.lock, func() bool {
		l.sweep(now)

		b, ok := l.buckets[key]
		if !ok || now.Sub(b.start) >= l.window {
			b = &bucket{start: now}
			l.buckets[key] = b
		}

		b.count++

		return b.count <= l.limit
	})
}

// Window returns the duration over which limit attempts are counted.
func (l *Limiter) Window() time.Duration {
	return l.window
}

// sweep removes expired buckets once the map grows past maxBuckets. The
// sweep is lazy: it only runs when the map is already large, so the common
// case does no extra work
func (l *Limiter) sweep(now time.Time) {
	if len(l.buckets) <= maxBuckets {
		return
	}

	// rare O(n) sweep; purges stale buckets
	for key, b := range l.buckets {
		if now.Sub(b.start) >= l.window {
			delete(l.buckets, key)
		}
	}
}
