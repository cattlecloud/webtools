package oauth

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/shoenig/go-conceal"
)

const defaultCookieName = "__Host-session"

type cookieOptions struct {
	name   string
	secure bool
	clock  func() time.Time
}

// CookieOption customizes a CookieFactory created by NewCookieFactory.
type CookieOption func(*cookieOptions)

// WithCookieName sets the name of the session cookie.
func WithCookieName(name string) CookieOption {
	return func(o *cookieOptions) { o.name = name }
}

// WithCookieClock sets the clock used to compute cookie expiration.
func WithCookieClock(now func() time.Time) CookieOption {
	return func(o *cookieOptions) {
		if now != nil {
			o.clock = now
		}
	}
}

// WithCookieSecure controls the Secure attribute on the session cookie.
// Session cookies are Secure by default; disabling it is intended only for
// local development over HTTP and must not be used in production.
func WithCookieSecure(secure bool) CookieOption {
	return func(o *cookieOptions) { o.secure = secure }
}

// CookieFactory creates session cookies carrying an opaque session token.
//
// Each cookie minted is of the same name; i.e. the name associated with the
// cookie in the requester's cookie jar (web browser / http client).
type CookieFactory struct {
	name   string
	secure bool
	clock  func() time.Time
}

// NewCookieFactory creates a CookieFactory.
//
// By default cookies use the __Host-session name with Secure, HttpOnly, and
// SameSite=Lax attributes.
func NewCookieFactory(opts ...CookieOption) (*CookieFactory, error) {
	o := &cookieOptions{
		name:   defaultCookieName,
		secure: true,
		clock:  time.Now,
	}

	for _, opt := range opts {
		if opt != nil {
			opt(o)
		}
	}

	if o.name == "" {
		return nil, errors.New("oauth: cookie name is required")
	}
	if !o.secure && strings.HasPrefix(o.name, "__Host-") {
		return nil, errors.New("oauth: __Host- cookie prefix requires Secure")
	}

	return &CookieFactory{
		name:   o.name,
		secure: o.secure,
		clock:  o.clock,
	}, nil
}

// Create mints a session cookie carrying the opaque session token.
func (cf *CookieFactory) Create(token *conceal.Text, ttl time.Duration) *http.Cookie {
	return &http.Cookie{
		Name:     cf.name,
		Value:    token.Unveil(),
		Path:     "/",
		HttpOnly: true,
		Expires:  cf.clock().Add(ttl),
		MaxAge:   int(ttl.Seconds()),
		SameSite: http.SameSiteLaxMode,
		Secure:   cf.secure,
	}
}

// Expire returns a cookie that instructs the browser to delete the session
// cookie.
func (cf *CookieFactory) Expire() *http.Cookie {
	return &http.Cookie{
		Name:     cf.name,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Expires:  time.Unix(1, 0).UTC(),
		MaxAge:   -1,
		SameSite: http.SameSiteLaxMode,
		Secure:   cf.secure,
	}
}
