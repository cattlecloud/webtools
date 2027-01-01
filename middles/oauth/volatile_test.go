package oauth

import (
	"testing"
	"time"

	"github.com/shoenig/go-conceal"
	"github.com/shoenig/test/must"
)

const size = 10

var _ Cache[rowid] = NewVolatileCache[rowid](size)

func key(s string) *conceal.Text {
	return conceal.New(s)
}

func TestVolatileCache_Get(t *testing.T) {
	t.Parallel()

	t.Run("cache hit", func(t *testing.T) {
		vc := NewVolatileCache[string](size)
		vc.Put(key("key-1"), "hello", 1*time.Minute)

		val, ok := vc.Get(key("key-1"))
		must.True(t, ok)
		must.Eq(t, "hello", val)
	})

	t.Run("same content different pointer", func(t *testing.T) {
		vc := NewVolatileCache[string](size)
		vc.Put(key("shared"), "value", 1*time.Minute)

		val, ok := vc.Get(key("shared"))
		must.True(t, ok)
		must.Eq(t, "value", val)
	})

	t.Run("cache miss", func(t *testing.T) {
		vc := NewVolatileCache[string](size)

		val, ok := vc.Get(key("non-existent"))
		must.False(t, ok)
		must.Eq(t, "", val)
	})

	t.Run("nil and empty tokens", func(t *testing.T) {
		vc := NewVolatileCache[string](size)

		val, ok := vc.Get(nil)
		must.False(t, ok)
		must.Eq(t, "", val)

		val, ok = vc.Get(conceal.New(""))
		must.False(t, ok)
		must.Eq(t, "", val)

		vc.Put(nil, "ignored", time.Minute)
		vc.Put(conceal.New(""), "ignored", time.Minute)
		must.NoError(t, vc.Delete(nil))
		must.NoError(t, vc.Delete(conceal.New("")))
	})

	t.Run("expired item", func(t *testing.T) {
		// mock the clock to control time
		now := time.Now()
		vc := NewVolatileCache[string](size)
		vc.clock = func() time.Time { return now }

		// put item with 1 minute TTL
		vc.Put(key("key-1"), "expired-meat", 1*time.Minute)

		// advance clock by 2 minutes
		now = now.Add(2 * time.Minute)

		val, ok := vc.Get(key("key-1"))

		// should return false and the item should be purged
		must.False(t, ok)
		must.Eq(t, "", val)

		// verify it was actually deleted from the cache
		must.False(t, vc.cache.Contains("key-1"))
	})
}

func TestVolatileCache_Put(t *testing.T) {
	t.Parallel()

	t.Run("overwrite existing key", func(t *testing.T) {
		vc := NewVolatileCache[int](size)

		vc.Put(key("count"), 1, 1*time.Minute)
		vc.Put(key("count"), 2, 1*time.Minute)

		val, ok := vc.Get(key("count"))
		must.True(t, ok)
		must.Eq(t, 2, val)
	})

	t.Run("overwrite does not grow", func(t *testing.T) {
		vc := NewVolatileCache[int](2)

		vc.Put(key("a"), 1, time.Minute)
		vc.Put(key("b"), 2, time.Minute)
		vc.Put(key("a"), 3, time.Minute)

		must.Eq(t, 2, vc.cache.Len())
	})
}

func TestVolatileCache_Delete(t *testing.T) {
	t.Parallel()

	t.Run("existing key", func(t *testing.T) {
		vc := NewVolatileCache[string](size)
		vc.Put(key("key-1"), "hello", 1*time.Minute)

		err := vc.Delete(key("key-1"))
		must.NoError(t, err)

		val, ok := vc.Get(key("key-1"))
		must.False(t, ok)
		must.Eq(t, "", val)
	})

	t.Run("missing key", func(t *testing.T) {
		vc := NewVolatileCache[string](size)
		err := vc.Delete(key("non-existent"))
		must.NoError(t, err)
	})
}

func TestVolatileCache_LRUEviction(t *testing.T) {
	t.Parallel()

	vc := NewVolatileCache[string](2)
	vc.Put(key("a"), "1", time.Minute)
	vc.Put(key("b"), "2", time.Minute)

	// touch "a" so "b" becomes least recently used
	val, ok := vc.Get(key("a"))
	must.True(t, ok)
	must.Eq(t, "1", val)

	vc.Put(key("c"), "3", time.Minute)

	_, ok = vc.Get(key("a"))
	must.True(t, ok)

	_, ok = vc.Get(key("b"))
	must.False(t, ok)

	_, ok = vc.Get(key("c"))
	must.True(t, ok)
}

func TestVolatileCache_LRUEvictsExpiredFirst(t *testing.T) {
	t.Parallel()

	now := time.Now()
	vc := NewVolatileCache[string](2)
	vc.clock = func() time.Time { return now }

	vc.Put(key("old"), "1", 1*time.Minute)
	vc.Put(key("fresh"), "2", time.Hour)
	now = now.Add(2 * time.Minute)

	vc.Put(key("new"), "3", time.Minute)

	_, ok := vc.Get(key("old"))
	must.False(t, ok)

	val, ok := vc.Get(key("fresh"))
	must.True(t, ok)
	must.Eq(t, "2", val)

	val, ok = vc.Get(key("new"))
	must.True(t, ok)
	must.Eq(t, "3", val)
}

func TestVolatileCache_Sweep(t *testing.T) {
	t.Parallel()

	now := time.Now()
	vc := NewVolatileCache[string](10)
	vc.clock = func() time.Time { return now }

	vc.Put(key("a"), "1", 1*time.Minute)
	vc.Put(key("b"), "2", 1*time.Minute)
	now = now.Add(2 * time.Minute)

	// an operation after the sweep interval removes expired entries
	vc.Put(key("c"), "3", time.Minute)

	must.Eq(t, 1, vc.cache.Len())
}
