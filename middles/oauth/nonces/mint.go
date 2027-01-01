package nonces

import (
	"errors"
	"sync"
	"time"

	"github.com/shoenig/go-conceal"
)

var (
	// ErrTokenNotValid indicates a token is unknown, expired, or already used.
	ErrTokenNotValid = errors.New("token not valid")

	// ErrCapacity indicates the maximum number of active nonces has been reached.
	ErrCapacity = errors.New("nonces: capacity reached")
)

const (
	defaultTTL      = 10 * time.Minute
	defaultCapacity = 4096
	sweepInterval   = time.Minute
)

// Option customizes a Mint created by New.
//
// Options with non-positive values (or nil clocks) are ignored, leaving the
// corresponding default in place.
type Option func(*mint)

// WithTTL sets how long a created nonce remains valid. Non-positive values are
// ignored.
func WithTTL(ttl time.Duration) Option {
	return func(m *mint) {
		if ttl > 0 {
			m.ttl = ttl
		}
	}
}

// WithCapacity sets the maximum number of active nonces held at once.
// Non-positive values are ignored.
func WithCapacity(capacity int) Option {
	return func(m *mint) {
		if capacity > 0 {
			m.capacity = capacity
		}
	}
}

// WithClock sets the clock used for expiration and sweeping. A nil function
// is ignored.
func WithClock(now func() time.Time) Option {
	return func(m *mint) {
		if now != nil {
			m.now = now
		}
	}
}

// Mint creates and consumes single-use nonces.
type Mint interface {
	Create() (*conceal.Text, error)
	Consume(*conceal.Text) error
}

type entry struct {
	token   *conceal.Text
	expires time.Time
}

// New creates a Mint that expires nonces after a TTL and bounds the number of
// active nonces.
func New(opts ...Option) Mint {
	m := &mint{
		ttl:      defaultTTL,
		capacity: defaultCapacity,
		now:      time.Now,
		entries:  make(map[string]entry),
	}

	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}

	return m
}

type mint struct {
	mu        sync.Mutex
	ttl       time.Duration
	capacity  int
	now       func() time.Time
	lastSweep time.Time
	entries   map[string]entry // full token -> entry
}

func (m *mint) Create() (*conceal.Text, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()

	// sweep expired nonces opportunistically and whenever at capacity
	if len(m.entries) >= m.capacity || m.lastSweep.IsZero() || now.Sub(m.lastSweep) >= sweepInterval {
		m.sweepLocked(now)
	}

	if len(m.entries) >= m.capacity {
		return nil, ErrCapacity
	}

	token := conceal.UUIDv4()
	for _, exists := m.entries[token.Unveil()]; exists; _, exists = m.entries[token.Unveil()] {
		token = conceal.UUIDv4()
	}

	m.entries[token.Unveil()] = entry{
		token:   token,
		expires: now.Add(m.ttl),
	}

	return token, nil
}

func (m *mint) Consume(proposal *conceal.Text) error {
	if proposal == nil || proposal.IsZero() {
		return ErrTokenNotValid
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	key := proposal.Unveil()

	e, exists := m.entries[key]
	if !exists {
		return ErrTokenNotValid
	}

	if !now.Before(e.expires) {
		delete(m.entries, key)
		return ErrTokenNotValid
	}

	// Verify the full token in constant time. The map key is already the full
	// token, but this guards against any key/hash mismatch assumptions.
	if !e.token.Equal(proposal) {
		return ErrTokenNotValid
	}

	delete(m.entries, key)
	return nil
}

// sweepLocked removes expired entries. m.mu must be held.
func (m *mint) sweepLocked(now time.Time) {
	for key, e := range m.entries {
		if !now.Before(e.expires) {
			delete(m.entries, key)
		}
	}
	m.lastSweep = now
}
