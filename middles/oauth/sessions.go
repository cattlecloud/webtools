package oauth

import (
	"errors"
	"net/http"
	"time"

	"github.com/shoenig/go-conceal"
)

var (
	// ErrNotFound indicates no live session exists for the session token.
	ErrNotFound = errors.New("session: not found")
)

// Unique is a unique number assigned to each user that can be associated
// with any number of sessions. Typically a ROWID number from a database.
type Unique interface {
	~int | ~int64 | ~uint | ~uint64
}

type sessionOptions struct {
	idleTimeout time.Duration
}

// SessionOption customizes a Sessions created by NewSessions.
type SessionOption func(*sessionOptions)

// WithSessionIdleTimeout enables sliding expiration. Sessions are initially
// capped at this duration and are extended to this duration on each lookup.
func WithSessionIdleTimeout(timeout time.Duration) SessionOption {
	return func(o *sessionOptions) {
		if timeout > 0 {
			o.idleTimeout = timeout
		}
	}
}

// Sessions manages server-side sessions keyed by an opaque token stored in a
// browser cookie.
type Sessions[U Unique] struct {
	cache       Cache[U]
	cookies     *CookieFactory
	idleTimeout time.Duration
}

// NewSessions creates a Sessions manager using cookies to mint session cookies
// and cache to store token to user ID mappings.
func NewSessions[U Unique](
	cookies *CookieFactory,
	cache Cache[U],
	opts ...SessionOption,
) (*Sessions[U], error) {
	if cookies == nil {
		return nil, errors.New("oauth: cookie factory is required")
	}
	if cache == nil {
		return nil, errors.New("oauth: session cache is required")
	}

	o := new(sessionOptions)
	for _, opt := range opts {
		if opt != nil {
			opt(o)
		}
	}

	return &Sessions[U]{
		cache:       cache,
		cookies:     cookies,
		idleTimeout: o.idleTimeout,
	}, nil
}

func (s *Sessions[U]) effectiveTTL(ttl time.Duration) time.Duration {
	if s.idleTimeout > 0 && ttl > s.idleTimeout {
		return s.idleTimeout
	}
	return ttl
}

// Create starts a new session for id and returns the session cookie.
func (s *Sessions[U]) Create(id U, ttl time.Duration) *http.Cookie {
	token := conceal.UUIDv4()
	ttl = s.effectiveTTL(ttl)
	s.cache.Put(token, id, ttl)
	return s.cookies.Create(token, ttl)
}

// Lookup resolves the user ID associated with token.
//
// If a session idle timeout is configured, the session TTL is extended and a
// refreshed cookie is returned for the handler to set on the response.
func (s *Sessions[U]) Lookup(token *conceal.Text) (U, *http.Cookie, error) {
	var zero U

	if token == nil || token.IsZero() {
		return zero, nil, ErrNotFound
	}

	id, exists := s.cache.Get(token)
	if !exists {
		return zero, nil, ErrNotFound
	}

	if s.idleTimeout > 0 {
		s.cache.Put(token, id, s.idleTimeout)
		return id, s.cookies.Create(token, s.idleTimeout), nil
	}

	return id, nil, nil
}

// Rotate replaces the session identified by oldToken with a new token and
// returns the new session cookie. Use this after a privilege change.
func (s *Sessions[U]) Rotate(oldToken *conceal.Text, ttl time.Duration) (*http.Cookie, error) {
	if oldToken == nil || oldToken.IsZero() {
		return nil, ErrNotFound
	}

	id, exists := s.cache.Get(oldToken)
	if !exists {
		return nil, ErrNotFound
	}

	newToken := conceal.UUIDv4()
	ttl = s.effectiveTTL(ttl)
	s.cache.Put(newToken, id, ttl)

	if err := s.cache.Delete(oldToken); err != nil {
		_ = s.cache.Delete(newToken)
		return nil, err
	}

	return s.cookies.Create(newToken, ttl), nil
}

// Delete removes the session for token from the cache.
func (s *Sessions[U]) Delete(token *conceal.Text) error {
	if token == nil || token.IsZero() {
		return nil
	}
	return s.cache.Delete(token)
}

// Logout deletes the session for token and returns a cookie that expires the
// browser's session cookie.
func (s *Sessions[U]) Logout(token *conceal.Text) (*http.Cookie, error) {
	if err := s.Delete(token); err != nil {
		return nil, err
	}
	return s.cookies.Expire(), nil
}
