// Package ratelimit provides a fixed-window rate limiter for stopping
// denial-of-service attacks, keyed by an arbitrary string such as a client IP
// address.
package ratelimit

import (
	"sync"
	"time"

	"github.com/shoenig/lang"
)

const (
	// defaultLimit is the number of attempts permitted per window when no
	// WithLimit option is provided.
	defaultLimit = 33

	// defaultWindow is the duration over which attempts are counted when no
	// WithWindow option is provided.
	defaultWindow = time.Hour

	// defaultMaxBuckets is the number of distinct keys to keep track of before
	// sweeping the expired entries when no WithMaxBuckets option is provided.
	defaultMaxBuckets = 4096
)

// Option customizes a Limiter created by New.
//
// Options with non-positive values are ignored, leaving the corresponding
// default in place.
type Option func(*Limiter)

// WithLimit sets the maximum number of attempts permitted per window.
// Non-positive values are ignored.
func WithLimit(limit int) Option {
	return func(l *Limiter) {
		if limit > 0 {
			l.limit = limit
		}
	}
}

// WithWindow sets the duration over which attempts are counted. Non-positive
// values are ignored.
func WithWindow(window time.Duration) Option {
	return func(l *Limiter) {
		if window > 0 {
			l.window = window
		}
	}
}

// WithMaxBuckets sets the number of distinct keys to keep track of before
// sweeping the expired entries. Non-positive values are ignored.
func WithMaxBuckets(n int) Option {
	return func(l *Limiter) {
		if n > 0 {
			l.maxBuckets = n
		}
	}
}

// WithClock sets the clock function used to determine the current time.
// A nil function is ignored, leaving time.Now in place.
func WithClock(now func() time.Time) Option {
	return func(l *Limiter) {
		if now != nil {
			l.now = now
		}
	}
}

// Limiter enforces a fixed-window rate limit keyed by some string, typically
// an IP address.
type Limiter struct {
	limit      int
	window     time.Duration
	maxBuckets int
	now        func() time.Time

	lock    *sync.Mutex
	buckets map[string]*bucket
}

// bucket counts the attempts observed within a single fixed window
type bucket struct {
	count int
	start time.Time
}

// New returns a Limiter permitting at most limit attempts per window.
//
// Without options, a Limiter permits 33 attempts per hour and tracks at most
// 4096 distinct keys before sweeping expired entries.
func New(opts ...Option) *Limiter {
	l := &Limiter{
		limit:      defaultLimit,
		window:     defaultWindow,
		maxBuckets: defaultMaxBuckets,
		now:        time.Now,
		lock:       new(sync.Mutex),
		buckets:    make(map[string]*bucket),
	}

	for _, opt := range opts {
		if opt != nil {
			opt(l)
		}
	}

	return l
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
	if len(l.buckets) <= l.maxBuckets {
		return
	}

	// rare O(n) sweep; purges stale buckets
	for key, b := range l.buckets {
		if now.Sub(b.start) >= l.window {
			delete(l.buckets, key)
		}
	}
}
