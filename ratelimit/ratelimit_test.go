package ratelimit

import (
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shoenig/test/must"
)

func TestNew_Defaults(t *testing.T) {
	t.Parallel()

	l := New()

	must.Eq(t, defaultLimit, l.limit)
	must.Eq(t, defaultWindow, l.Window())
	must.Eq(t, defaultMaxBuckets, l.maxBuckets)
}

func TestNew_IgnoresNonPositive(t *testing.T) {
	t.Parallel()

	l := New(
		WithLimit(0),
		WithWindow(-time.Second),
		WithMaxBuckets(-1),
	)

	must.Eq(t, defaultLimit, l.limit)
	must.Eq(t, defaultWindow, l.Window())
	must.Eq(t, defaultMaxBuckets, l.maxBuckets)
}

func TestNew_Options(t *testing.T) {
	t.Parallel()

	l := New(
		WithLimit(7),
		WithWindow(42*time.Second),
		WithMaxBuckets(128),
	)

	must.Eq(t, 7, l.limit)
	must.Eq(t, 42*time.Second, l.Window())
	must.Eq(t, 128, l.maxBuckets)
}

func TestAllow_WithinLimit(t *testing.T) {
	t.Parallel()

	l := New(WithLimit(3), WithWindow(time.Hour))

	must.True(t, l.Allow("ip"))
	must.True(t, l.Allow("ip"))
	must.True(t, l.Allow("ip"))
	must.False(t, l.Allow("ip"))
}

func TestWithClock(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	l := New(
		WithLimit(1),
		WithWindow(time.Hour),
		WithClock(func() time.Time { return now }),
	)

	must.True(t, l.Allow("ip"))
	must.False(t, l.Allow("ip"))

	// a nil clock is ignored, keeping the configured clock
	WithClock(nil)(l)
	must.False(t, l.Allow("ip"))

	now = now.Add(time.Hour + time.Second)
	must.True(t, l.Allow("ip"))
}

func TestAllow_WindowResets(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	l := New(
		WithLimit(2),
		WithWindow(time.Hour),
		WithClock(func() time.Time { return now }),
	)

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

	l := New(WithLimit(1), WithWindow(time.Hour))

	must.True(t, l.Allow("one"))
	must.True(t, l.Allow("two"))
	must.False(t, l.Allow("one"))
}

func TestAllow_SweepsExpired(t *testing.T) {
	t.Parallel()

	const threshold = 16

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	l := New(
		WithLimit(1),
		WithWindow(time.Hour),
		WithMaxBuckets(threshold),
		WithClock(func() time.Time { return now }),
	)

	// fill the map past the sweep threshold with distinct keys
	for i := range threshold + 1 {
		must.True(t, l.Allow("ip-"+strconv.Itoa(i)))
	}
	must.Eq(t, threshold+1, len(l.buckets))

	// once the window elapses the next Allow sweeps all expired buckets
	now = now.Add(2 * time.Hour)
	must.True(t, l.Allow("fresh"))
	must.Eq(t, 1, len(l.buckets))
}

func TestAllow_Concurrent(t *testing.T) {
	t.Parallel()

	const limit = 100
	l := New(WithLimit(limit), WithWindow(time.Hour))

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

	l := New(WithLimit(3), WithWindow(42*time.Second))
	must.Eq(t, 42*time.Second, l.Window())
}
