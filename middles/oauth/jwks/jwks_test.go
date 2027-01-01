package jwks

import (
	"crypto/rsa"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shoenig/test/must"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

var testKey = &rsa.PublicKey{N: big.NewInt(3233), E: 17}

// parseKids decodes a JSON array of key IDs and maps each to testKey.
func parseKids(body []byte) (map[string]*rsa.PublicKey, error) {
	var kids []string
	if err := json.Unmarshal(body, &kids); err != nil {
		return nil, err
	}
	keys := make(map[string]*rsa.PublicKey, len(kids))
	for _, kid := range kids {
		keys[kid] = testKey
	}
	return keys, nil
}

func writeKids(w http.ResponseWriter, kids ...string) {
	_ = json.NewEncoder(w).Encode(kids)
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("condition not met before deadline")
}

func newTestCache(t *testing.T, url string, clock *fakeClock, tweaks func(*Config)) *Cache {
	t.Helper()
	cfg := Config{
		URL:   url,
		Parse: parseKids,
		Clock: clock.Now,
	}
	if tweaks != nil {
		tweaks(&cfg)
	}
	return New(cfg)
}

func TestCache_Get(t *testing.T) {
	t.Parallel()

	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		writeKids(w, "known")
	}))
	t.Cleanup(server.Close)

	clock := newFakeClock()
	c := newTestCache(t, server.URL, clock, nil)

	key, err := c.Get("known")
	must.NoError(t, err)
	must.Eq(t, testKey, key)
	must.Eq(t, int64(1), hits.Load())

	// cached lookup makes no request
	key, err = c.Get("known")
	must.NoError(t, err)
	must.Eq(t, testKey, key)
	must.Eq(t, int64(1), hits.Load())
}

func TestCache_CooldownUnknownKids(t *testing.T) {
	t.Parallel()

	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		writeKids(w, "known")
	}))
	t.Cleanup(server.Close)

	clock := newFakeClock()
	c := newTestCache(t, server.URL, clock, func(cfg *Config) {
		cfg.minRefresh = time.Minute
		cfg.unknownTTL = 5 * time.Minute
	})

	_, err := c.Get("known")
	must.NoError(t, err)
	must.Eq(t, int64(1), hits.Load())

	// arbitrary unknown kids within the cooldown cause no fetches
	for i := range 100 {
		_, err := c.Get("random-" + string(rune('a'+i%26)))
		must.Error(t, err)
	}
	must.Eq(t, int64(1), hits.Load())

	// after cooldown, one more fetch is allowed
	clock.Advance(time.Minute + time.Second)
	_, err = c.Get("fresh-unknown")
	must.Error(t, err)
	must.Eq(t, int64(2), hits.Load())

	// and then the cooldown applies again
	_, err = c.Get("another-unknown")
	must.Error(t, err)
	must.Eq(t, int64(2), hits.Load())
}

func TestCache_Singleflight(t *testing.T) {
	t.Parallel()

	var hits atomic.Int64
	started := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			close(started)
			<-release
		}
		writeKids(w, "known")
	}))
	t.Cleanup(server.Close)

	clock := newFakeClock()
	c := newTestCache(t, server.URL, clock, nil)

	const workers = 50
	var wg sync.WaitGroup
	var errs atomic.Int64
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			if _, err := c.Get("known"); err != nil {
				errs.Add(1)
			}
		}()
	}

	<-started
	close(release)
	wg.Wait()

	must.Eq(t, int64(0), errs.Load())
	must.Eq(t, int64(1), hits.Load())
}

func TestCache_StaleWhileRevalidate(t *testing.T) {
	t.Parallel()

	var hits atomic.Int64
	refreshing := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) > 1 {
			close(refreshing)
		}
		writeKids(w, "known")
	}))
	t.Cleanup(server.Close)

	clock := newFakeClock()
	c := newTestCache(t, server.URL, clock, func(cfg *Config) {
		cfg.minRefresh = time.Second
		cfg.defaultKeyTTL = 10 * time.Second
	})

	_, err := c.Get("known")
	must.NoError(t, err)
	must.Eq(t, int64(1), hits.Load())

	// expire the key and pass the cooldown
	clock.Advance(11 * time.Second)

	// stale key is served immediately, and a refresh is triggered
	key, err := c.Get("known")
	must.NoError(t, err)
	must.Eq(t, testKey, key)

	select {
	case <-refreshing:
	case <-time.After(2 * time.Second):
		t.Fatal("background refresh did not occur")
	}

	// wait for refresh completion
	waitFor(t, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.inflight == nil
	})
	must.Eq(t, int64(2), hits.Load())

	// a second stale lookup in the same TTL window does not refetch
	_, err = c.Get("known")
	must.NoError(t, err)
	must.Eq(t, int64(2), hits.Load())
}

func TestCache_FailedRefreshKeepsStaleKeys(t *testing.T) {
	t.Parallel()

	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			writeKids(w, "known")
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)

	clock := newFakeClock()
	c := newTestCache(t, server.URL, clock, func(cfg *Config) {
		cfg.minRefresh = time.Second
	})

	_, err := c.Get("known")
	must.NoError(t, err)

	clock.Advance(2 * time.Second)

	// trigger a synchronous refresh via an unknown kid; it fails
	_, err = c.Get("missing")
	must.Error(t, err)
	must.Eq(t, int64(2), hits.Load())

	// previously cached key is still served
	key, err := c.Get("known")
	must.NoError(t, err)
	must.Eq(t, testKey, key)
	// no extra fetch within cooldown
	must.Eq(t, int64(2), hits.Load())
}

func TestCache_Non2xx(t *testing.T) {
	t.Parallel()

	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)

	clock := newFakeClock()
	c := newTestCache(t, server.URL, clock, nil)

	_, err := c.Get("known")
	must.Error(t, err)
	must.Eq(t, int64(1), hits.Load())

	// second lookup fails without a request
	_, err = c.Get("known")
	must.Error(t, err)
	must.Eq(t, int64(1), hits.Load())
}

func TestCache_OversizedBody(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`["a-very-long-key-id-exceeding-the-limit"]`))
	}))
	t.Cleanup(server.Close)

	clock := newFakeClock()
	c := newTestCache(t, server.URL, clock, func(cfg *Config) {
		cfg.maxBodyBytes = 16
	})

	_, err := c.Get("known")
	must.Error(t, err)

	key, err := c.Get("known")
	must.Error(t, err)
	must.Nil(t, key)
}

func TestCache_MalformedBody(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"not":"an array"}`))
	}))
	t.Cleanup(server.Close)

	clock := newFakeClock()
	c := newTestCache(t, server.URL, clock, nil)

	_, err := c.Get("known")
	must.Error(t, err)
}

func TestCache_BadURL(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	c := newTestCache(t, "://bad-url", clock, nil)

	_, err := c.Get("known")
	must.Error(t, err)
}

func TestCache_NegativeCache(t *testing.T) {
	t.Parallel()

	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		writeKids(w, "known")
	}))
	t.Cleanup(server.Close)

	clock := newFakeClock()
	c := newTestCache(t, server.URL, clock, func(cfg *Config) {
		cfg.minRefresh = 10 * time.Second
		cfg.unknownTTL = 5 * time.Minute
	})

	_, err := c.Get("ghost")
	must.Error(t, err)
	must.Eq(t, int64(1), hits.Load())

	// past cooldown but within negative cache TTL: no fetch
	clock.Advance(20 * time.Second)
	_, err = c.Get("ghost")
	must.Error(t, err)
	must.Eq(t, int64(1), hits.Load())

	// past negative cache TTL and cooldown: fetch retried
	clock.Advance(5 * time.Minute)
	_, err = c.Get("ghost")
	must.Error(t, err)
	must.Eq(t, int64(2), hits.Load())
}

func TestCache_Refresh(t *testing.T) {
	t.Parallel()

	parseLabel := func(body []byte) (map[string]*rsa.PublicKey, error) {
		var label string
		if err := json.Unmarshal(body, &label); err != nil {
			return nil, err
		}
		return map[string]*rsa.PublicKey{
			"k": {N: new(big.Int).SetBytes([]byte(label)), E: 17},
		}, nil
	}

	t.Run("rotation and cooldown", func(t *testing.T) {
		var hits atomic.Int64
		var mu sync.Mutex
		label := "one"

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			mu.Lock()
			current := label
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(current)
		}))
		t.Cleanup(server.Close)

		clock := newFakeClock()
		c := New(Config{
			URL:        server.URL,
			Parse:      parseLabel,
			Clock:      clock.Now,
			minRefresh: time.Minute,
		})

		pub, err := c.Get("k")
		must.NoError(t, err)
		must.Eq(t, "one", string(pub.N.Bytes()))
		must.Eq(t, int64(1), hits.Load())

		mu.Lock()
		label = "two"
		mu.Unlock()

		// blocked by cooldown
		must.False(t, c.Refresh())
		must.Eq(t, int64(1), hits.Load())
		pub, err = c.Get("k")
		must.NoError(t, err)
		must.Eq(t, "one", string(pub.N.Bytes()))

		// allowed after cooldown
		clock.Advance(time.Minute + time.Second)
		must.True(t, c.Refresh())
		must.Eq(t, int64(2), hits.Load())

		pub, err = c.Get("k")
		must.NoError(t, err)
		must.Eq(t, "two", string(pub.N.Bytes()))

		// immediately after, cooldown applies again
		must.False(t, c.Refresh())
		must.Eq(t, int64(2), hits.Load())
	})

	t.Run("failed refresh keeps keys", func(t *testing.T) {
		var hits atomic.Int64
		var fail atomic.Bool
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			if fail.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode("one")
		}))
		t.Cleanup(server.Close)

		clock := newFakeClock()
		c := New(Config{
			URL:        server.URL,
			Parse:      parseLabel,
			Clock:      clock.Now,
			minRefresh: time.Minute,
		})

		pub, err := c.Get("k")
		must.NoError(t, err)
		must.Eq(t, "one", string(pub.N.Bytes()))

		fail.Store(true)
		clock.Advance(time.Minute + time.Second)
		must.False(t, c.Refresh())
		must.Eq(t, int64(2), hits.Load())

		pub, err = c.Get("k")
		must.NoError(t, err)
		must.Eq(t, "one", string(pub.N.Bytes()))
	})

	t.Run("singleflight", func(t *testing.T) {
		var hits atomic.Int64
		started := make(chan struct{})
		release := make(chan struct{})
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if hits.Add(1) == 2 {
				close(started)
				<-release
			}
			_ = json.NewEncoder(w).Encode("two")
		}))
		t.Cleanup(server.Close)

		clock := newFakeClock()
		c := New(Config{
			URL:        server.URL,
			Parse:      parseLabel,
			Clock:      clock.Now,
			minRefresh: time.Minute,
		})

		_, err := c.Get("k")
		must.NoError(t, err)
		clock.Advance(time.Minute + time.Second)

		const workers = 20
		var wg sync.WaitGroup
		var successes atomic.Int64
		wg.Add(workers)
		for range workers {
			go func() {
				defer wg.Done()
				if c.Refresh() {
					successes.Add(1)
				}
			}()
		}

		<-started
		close(release)
		wg.Wait()

		must.Eq(t, int64(2), hits.Load())
		must.True(t, successes.Load() >= 1)
	})
}

func TestCache_HeaderTTL(t *testing.T) {
	t.Parallel()

	c := New(Config{
		defaultKeyTTL: time.Hour,
		minKeyTTL:     time.Minute,
		maxKeyTTL:     24 * time.Hour,
	})

	now := time.Date(2024, 10, 31, 13, 50, 10, 0, time.UTC)

	t.Run("expires", func(t *testing.T) {
		h := http.Header{"Expires": {"Fri, 01 Nov 2024 00:34:53 GMT"}}
		ttl := c.headerTTL(now, h)
		must.Eq(t, 10*time.Hour+44*time.Minute+43*time.Second, ttl)
	})

	t.Run("cache-control-preferred", func(t *testing.T) {
		h := http.Header{
			"Cache-Control": {"public, max-age=3600"},
			"Expires":       {"Fri, 01 Nov 2024 00:34:53 GMT"},
		}
		ttl := c.headerTTL(now, h)
		must.Eq(t, time.Hour, ttl)
	})

	t.Run("cache-control-clamped-max", func(t *testing.T) {
		h := http.Header{"Cache-Control": {"max-age=999999"}}
		ttl := c.headerTTL(now, h)
		must.Eq(t, 24*time.Hour, ttl)
	})

	t.Run("expires-in-past-clamped-min", func(t *testing.T) {
		h := http.Header{"Expires": {"Thu, 31 Oct 2024 13:00:00 GMT"}}
		ttl := c.headerTTL(now, h)
		must.Eq(t, time.Minute, ttl)
	})

	t.Run("parse-failure", func(t *testing.T) {
		h := http.Header{"Expires": {"Bob, 01 Nov 2024 00:34:53 GMT"}}
		ttl := c.headerTTL(now, h)
		must.Eq(t, time.Hour, ttl)
	})

	t.Run("no-headers", func(t *testing.T) {
		ttl := c.headerTTL(now, http.Header{})
		must.Eq(t, time.Hour, ttl)
	})
}

func TestCache_ErrUnknownKey(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeKids(w, "known")
	}))
	t.Cleanup(server.Close)

	clock := newFakeClock()
	c := newTestCache(t, server.URL, clock, nil)

	_, err := c.Get("missing")
	must.Error(t, err)
	must.True(t, errors.Is(err, ErrUnknownKey))
}
