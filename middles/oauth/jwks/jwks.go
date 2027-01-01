// Package jwks provides a cache for JSON Web Key Sets fetched from an identity
// provider.
//
// The cache is designed to be safe to use from an unauthenticated request
// path: keys are fetched at most once per cooldown period, concurrent lookups
// share a single in-flight fetch, stale keys are served while a refresh is in
// progress, and unknown key IDs are negatively cached.
package jwks

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"cattlecloud.net/go/webtools/httpclient"
)

const (
	defaultMinRefresh     = 1 * time.Minute
	defaultUnknownTTL     = 5 * time.Minute
	defaultKeyTTL         = 1 * time.Hour
	defaultMinKeyTTL      = 1 * time.Minute
	defaultMaxKeyTTL      = 24 * time.Hour
	defaultMaxBodyBytes   = 1 << 20 // 1 MiB
	defaultRequestTimeout = 15 * time.Second
	defaultMaxUnknown     = 1024
)

// ErrUnknownKey is returned when a key ID is not present in the provider's
// key set.
var ErrUnknownKey = errors.New("jwks: unknown key id")

// Parser converts a raw JWKS response body into a map of key IDs to public
// keys.
type Parser func([]byte) (map[string]*rsa.PublicKey, error)

// Config configures a Cache.
type Config struct {
	// URL is the endpoint serving the JWKS document.
	URL string

	// Client is used to fetch the JWKS document. Defaults to
	// httpclient.Get().
	Client *http.Client

	// Parse decodes the raw response body into keys.
	Parse Parser

	// Clock returns the current time. Defaults to time.Now.
	Clock func() time.Time

	// Policy knobs, exposed only for same-package tests.
	minRefresh     time.Duration
	unknownTTL     time.Duration
	defaultKeyTTL  time.Duration
	minKeyTTL      time.Duration
	maxKeyTTL      time.Duration
	maxBodyBytes   int64
	requestTimeout time.Duration
	maxUnknown     int
}

// Cache maintains a cached copy of a provider's JSON Web Key Set.
type Cache struct {
	url            string
	client         *http.Client
	parse          Parser
	clock          func() time.Time
	minRefresh     time.Duration
	unknownTTL     time.Duration
	defaultKeyTTL  time.Duration
	minKeyTTL      time.Duration
	maxKeyTTL      time.Duration
	maxBodyBytes   int64
	requestTimeout time.Duration
	maxUnknown     int

	mu          sync.Mutex
	keys        map[string]*rsa.PublicKey
	keyTTL      time.Duration
	fetchedAt   time.Time
	lastAttempt time.Time
	lastErr     error
	unknown     map[string]time.Time
	inflight    chan struct{}
}

// New creates a Cache from cfg.
func New(cfg Config) *Cache {
	c := &Cache{
		url:            cfg.URL,
		client:         cfg.Client,
		parse:          cfg.Parse,
		clock:          cfg.Clock,
		minRefresh:     cfg.minRefresh,
		unknownTTL:     cfg.unknownTTL,
		defaultKeyTTL:  cfg.defaultKeyTTL,
		minKeyTTL:      cfg.minKeyTTL,
		maxKeyTTL:      cfg.maxKeyTTL,
		maxBodyBytes:   cfg.maxBodyBytes,
		requestTimeout: cfg.requestTimeout,
		maxUnknown:     cfg.maxUnknown,
		keys:           make(map[string]*rsa.PublicKey),
		unknown:        make(map[string]time.Time),
	}
	if c.client == nil {
		c.client = httpclient.Get()
	}
	if c.clock == nil {
		c.clock = time.Now
	}
	if c.minRefresh <= 0 {
		c.minRefresh = defaultMinRefresh
	}
	if c.unknownTTL <= 0 {
		c.unknownTTL = defaultUnknownTTL
	}
	if c.defaultKeyTTL <= 0 {
		c.defaultKeyTTL = defaultKeyTTL
	}
	if c.minKeyTTL <= 0 {
		c.minKeyTTL = defaultMinKeyTTL
	}
	if c.maxKeyTTL <= 0 {
		c.maxKeyTTL = defaultMaxKeyTTL
	}
	if c.maxKeyTTL < c.minKeyTTL {
		c.maxKeyTTL = c.minKeyTTL
	}
	if c.maxBodyBytes <= 0 {
		c.maxBodyBytes = defaultMaxBodyBytes
	}
	if c.requestTimeout <= 0 {
		c.requestTimeout = defaultRequestTimeout
	}
	if c.maxUnknown <= 0 {
		c.maxUnknown = defaultMaxUnknown
	}
	return c
}

// Refresh attempts to refresh the cached key set, subject to the refresh
// cooldown and singleflight rules. It returns true if a fetch succeeded.
func (c *Cache) Refresh() bool {
	now := c.clock()

	c.mu.Lock()
	if c.inflight != nil {
		wait := c.inflight
		c.mu.Unlock()
		<-wait
		c.mu.Lock()
		ok := c.lastErr == nil
		c.mu.Unlock()
		return ok
	}
	if !c.reserveLocked(now) {
		c.mu.Unlock()
		return false
	}
	ch := c.inflight
	c.mu.Unlock()

	c.refresh(ch)

	c.mu.Lock()
	ok := c.lastErr == nil
	c.mu.Unlock()
	return ok
}

// Get returns the public key for kid.
//
// If the key is already cached it is returned immediately, even if stale; a
// stale entry may trigger a single background refresh. If the key is not
// cached, at most one synchronous fetch is attempted, subject to the refresh
// cooldown.
func (c *Cache) Get(kid string) (*rsa.PublicKey, error) {
	for {
		now := c.clock()

		c.mu.Lock()

		if key, exists := c.keys[kid]; exists {
			stale := c.fetchedAt.IsZero() || now.Sub(c.fetchedAt) >= c.keyTTL
			if stale && c.reserveLocked(now) {
				ch := c.inflight
				go c.refresh(ch)
			}
			c.mu.Unlock()
			return key, nil
		}

		if until, ok := c.unknown[kid]; ok && now.Before(until) {
			c.mu.Unlock()
			return nil, ErrUnknownKey
		}

		// Another fetch is already in flight; wait for it and re-check.
		if c.inflight != nil {
			wait := c.inflight
			c.mu.Unlock()
			<-wait
			continue
		}

		// Cooldown has not elapsed since the last attempt; fail fast.
		if !c.lastAttempt.IsZero() && now.Sub(c.lastAttempt) < c.minRefresh {
			lastErr := c.lastErr
			c.recordUnknownLocked(kid, now)
			c.mu.Unlock()
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, ErrUnknownKey
		}

		// Perform a synchronous, single-flight fetch.
		if !c.reserveLocked(now) {
			c.mu.Unlock()
			continue
		}
		ch := c.inflight
		c.mu.Unlock()

		c.refresh(ch)
		// Loop to pick up the refreshed keys.
	}
}

// reserveLocked reserves the single in-flight refresh slot if the cooldown
// has elapsed. c.mu must be held.
func (c *Cache) reserveLocked(now time.Time) bool {
	if c.inflight != nil {
		return false
	}
	if !c.lastAttempt.IsZero() && now.Sub(c.lastAttempt) < c.minRefresh {
		return false
	}
	c.lastAttempt = now
	c.inflight = make(chan struct{})
	return true
}

// refresh fetches and installs the key set, then closes ch to wake waiters.
func (c *Cache) refresh(ch chan struct{}) {
	keys, ttl, err := c.fetch()

	now := c.clock()

	c.mu.Lock()
	if err != nil {
		c.lastErr = err
	} else {
		c.keys = keys
		c.keyTTL = ttl
		c.fetchedAt = now
		c.lastErr = nil
		for kid := range c.unknown {
			if _, exists := keys[kid]; exists {
				delete(c.unknown, kid)
			}
		}
	}
	c.inflight = nil
	close(ch)
	c.mu.Unlock()
}

func (c *Cache) fetch() (map[string]*rsa.PublicKey, time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), c.requestTimeout)
	defer cancel()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return nil, 0, err
	}

	response, err := c.client.Do(request)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("jwks: unexpected HTTP status %s", response.Status)
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, c.maxBodyBytes+1))
	if err != nil {
		return nil, 0, err
	}
	if int64(len(body)) > c.maxBodyBytes {
		return nil, 0, errors.New("jwks: response body exceeds maximum size")
	}

	keys, err := c.parse(body)
	if err != nil {
		return nil, 0, err
	}
	if len(keys) == 0 {
		return nil, 0, errors.New("jwks: no keys in response")
	}

	ttl := c.headerTTL(c.clock(), response.Header)
	return keys, ttl, nil
}

func (c *Cache) headerTTL(now time.Time, header http.Header) time.Duration {
	if cacheControl := header.Get("Cache-Control"); cacheControl != "" {
		for _, directive := range strings.Split(cacheControl, ",") {
			directive = strings.ToLower(strings.TrimSpace(directive))
			if value, ok := strings.CutPrefix(directive, "max-age="); ok {
				value = strings.Trim(value, `"`)
				if seconds, err := strconv.Atoi(strings.TrimSpace(value)); err == nil {
					return c.clampTTL(time.Duration(seconds) * time.Second)
				}
			}
		}
	}

	if expires := header.Get("Expires"); expires != "" {
		if t, err := http.ParseTime(expires); err == nil {
			return c.clampTTL(t.Sub(now))
		}
	}

	return c.defaultKeyTTL
}

func (c *Cache) clampTTL(ttl time.Duration) time.Duration {
	if ttl < c.minKeyTTL {
		return c.minKeyTTL
	}
	if ttl > c.maxKeyTTL {
		return c.maxKeyTTL
	}
	return ttl
}

// recordUnknownLocked adds kid to the bounded negative cache. c.mu must be
// held.
func (c *Cache) recordUnknownLocked(kid string, now time.Time) {
	if _, exists := c.unknown[kid]; !exists && len(c.unknown) >= c.maxUnknown {
		c.sweepUnknownLocked(now)
		if len(c.unknown) >= c.maxUnknown {
			var oldest string
			var oldestUntil time.Time
			for key, until := range c.unknown {
				if oldest == "" || until.Before(oldestUntil) {
					oldest = key
					oldestUntil = until
				}
			}
			if oldest != "" {
				delete(c.unknown, oldest)
			}
		}
	}
	c.unknown[kid] = now.Add(c.unknownTTL)
}

func (c *Cache) sweepUnknownLocked(now time.Time) {
	for kid, until := range c.unknown {
		if !now.Before(until) {
			delete(c.unknown, kid)
		}
	}
}
