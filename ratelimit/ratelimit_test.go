package ratelimit

import (
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shoenig/test/must"
)

func TestAllow_WithinLimit(t *testing.T) {
	t.Parallel()

	l := New(3, time.Hour)

	must.True(t, l.Allow("ip"))
	must.True(t, l.Allow("ip"))
	must.True(t, l.Allow("ip"))
	must.False(t, l.Allow("ip"))
}

func TestAllow_WindowResets(t *testing.T) {
	t.Parallel()

	l := New(2, time.Hour)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	l.now = func() time.Time { return now }

	must.True(t, l.Allow("ip"))
	must.True(t, l.Allow("ip"))
	must.False(t, l.Allow("ip"))

	// advance past the window boundary; the count must reset
	now = now.Add(time.Hour + time.Second)
	must.True(t, l.Allow("ip"))
	must.True(t, l.Allow("ip"))
	must.False(t, l.Allow("ip"))
}

func TestAllow_KeysIndependent(t *testing.T) {
	t.Parallel()

	l := New(1, time.Hour)

	must.True(t, l.Allow("one"))
	must.True(t, l.Allow("two"))
	must.False(t, l.Allow("one"))
}

func TestAllow_SweepsExpired(t *testing.T) {
	t.Parallel()

	l := New(1, time.Hour)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	l.now = func() time.Time { return now }

	// fill the map past the sweep threshold with distinct keys
	for i := 0; i < maxBuckets+1; i++ {
		must.True(t, l.Allow("ip-"+strconv.Itoa(i)))
	}
	must.Eq(t, maxBuckets+1, len(l.buckets))

	// once the window elapses the next Allow sweeps all expired buckets
	now = now.Add(2 * time.Hour)
	must.True(t, l.Allow("fresh"))
	must.Eq(t, 1, len(l.buckets))
}

func TestAllow_Concurrent(t *testing.T) {
	t.Parallel()

	const limit = 100
	l := New(limit, time.Hour)

	const workers = 1000
	var allowed atomic.Int64

	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			if l.Allow("ip") {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()

	must.Eq(t, int64(limit), allowed.Load())
}

func TestWindow(t *testing.T) {
	t.Parallel()

	l := New(3, 42*time.Second)
	must.Eq(t, 42*time.Second, l.Window())
}
