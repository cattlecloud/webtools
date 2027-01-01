package oauth

import (
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2"
	"github.com/shoenig/go-conceal"
)

const (
	defaultCacheCapacity = 4096
	cacheSweepInterval   = time.Minute
)

// Cache maps concealed session tokens to values.
//
// The key is *conceal.Text, which is non-comparable by value (conceal.Text is
// not comparable, and *conceal.Text compares by pointer identity). Implementations
// must key entries by token content and must not use *conceal.Text pointers as
// map keys.
type Cache[T any] interface {
	Get(*conceal.Text) (T, bool)
	Put(*conceal.Text, T, time.Duration)
	Delete(*conceal.Text) error
}

type entry[T any] struct {
	value      T
	expiration time.Time
}

// NewVolatileCache creates an in-memory implementation of Cache with a
// maximum capacity. If capacity is non-positive, defaultCacheCapacity is used.
func NewVolatileCache[T any](capacity int) *VolatileCache[T] {
	if capacity <= 0 {
		capacity = defaultCacheCapacity
	}

	items, err := lru.New[string, *entry[T]](capacity)
	if err != nil {
		// unreachable because capacity is positive
		panic(err)
	}

	return &VolatileCache[T]{
		capacity: capacity,
		clock:    time.Now,
		cache:    items,
	}
}

// VolatileCache is a bounded, in-memory implementation of Cache with LRU
// eviction and lazy expiration sweeping.
//
// This implementation should likely not be used for production services; doing
// so implies that any process restart will cause all sessions to be wiped out.
// Most services should make use of memcached, redis, etc.
type VolatileCache[T any] struct {
	lock      sync.Mutex
	capacity  int
	clock     func() time.Time
	lastSweep time.Time
	cache     *lru.Cache[string, *entry[T]]
}

func (vc *VolatileCache[T]) Get(token *conceal.Text) (T, bool) {
	var zero T
	if token == nil || token.IsZero() {
		return zero, false
	}

	now := vc.clock()

	vc.lock.Lock()
	defer vc.lock.Unlock()

	vc.maybeSweepLocked(now)
	return vc.getLocked(token.Unveil(), now)
}

func (vc *VolatileCache[T]) getLocked(key string, now time.Time) (T, bool) {
	var zero T

	entry, ok := vc.cache.Get(key)
	if !ok {
		return zero, false
	}

	if !now.Before(entry.expiration) {
		vc.cache.Remove(key)
		return zero, false
	}

	return entry.value, true
}

func (vc *VolatileCache[T]) Put(token *conceal.Text, value T, ttl time.Duration) {
	if token == nil || token.IsZero() {
		return
	}
	key := token.Unveil()

	now := vc.clock()

	vc.lock.Lock()
	defer vc.lock.Unlock()

	vc.maybeSweepLocked(now)

	// Prefer evicting expired entries before live ones when at capacity.
	if !vc.cache.Contains(key) && vc.cache.Len() >= vc.capacity {
		vc.sweepLocked(now)
	}

	vc.cache.Add(key, &entry[T]{
		value:      value,
		expiration: now.Add(ttl),
	})
}

func (vc *VolatileCache[T]) Delete(token *conceal.Text) error {
	if token == nil || token.IsZero() {
		return nil
	}

	vc.lock.Lock()
	defer vc.lock.Unlock()

	vc.cache.Remove(token.Unveil())
	return nil
}

func (vc *VolatileCache[T]) maybeSweepLocked(now time.Time) {
	if vc.lastSweep.IsZero() || now.Sub(vc.lastSweep) >= cacheSweepInterval {
		vc.sweepLocked(now)
	}
}

func (vc *VolatileCache[T]) sweepLocked(now time.Time) {
	for _, key := range vc.cache.Keys() {
		entry, ok := vc.cache.Peek(key)
		if !ok {
			continue
		}
		if !now.Before(entry.expiration) {
			vc.cache.Remove(key)
		}
	}
	vc.lastSweep = now
}
