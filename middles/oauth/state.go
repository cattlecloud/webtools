package oauth

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
	"time"

	"cattlecloud.net/go/webtools/middles/oauth/nonces"
	"github.com/shoenig/go-conceal"
)

const (
	defaultStateCookieName = "__Host-oauth_state"
	defaultStateTTL        = 10 * time.Minute
	defaultStateCapacity   = 4096
)

// ErrStateNotValid indicates an OAuth state value or its browser cookie failed
// validation.
var ErrStateNotValid = errors.New("oauth: state not valid")

type stateOptions struct {
	name     string
	secure   bool
	ttl      time.Duration
	capacity int
	now      func() time.Time
}

// StateOption customizes a StateManager created by NewStateManager.
type StateOption func(*stateOptions)

// WithStateCookieName sets the name of the browser cookie used to bind OAuth
// state to the initiating browser.
func WithStateCookieName(name string) StateOption {
	return func(o *stateOptions) { o.name = name }
}

// WithStateTTL sets how long a created state remains valid. Non-positive
// values are ignored.
func WithStateTTL(ttl time.Duration) StateOption {
	return func(o *stateOptions) {
		if ttl > 0 {
			o.ttl = ttl
		}
	}
}

// WithStateCapacity sets the maximum number of pending states held at once.
// Non-positive values are ignored.
func WithStateCapacity(capacity int) StateOption {
	return func(o *stateOptions) {
		if capacity > 0 {
			o.capacity = capacity
		}
	}
}

// WithStateSecure controls the Secure attribute on the state cookie. State
// cookies are Secure by default; disabling it is intended only for local
// development over HTTP and must not be used in production.
func WithStateSecure(secure bool) StateOption {
	return func(o *stateOptions) { o.secure = secure }
}

// StateManager creates and verifies browser-bound OAuth state values.
//
// Each state is a single-use random token tracked server-side until it expires
// and is additionally bound to the initiating browser with a double-submit
// cookie.
type StateManager struct {
	name   string
	secure bool
	ttl    time.Duration
	now    func() time.Time
	mint   nonces.Mint
}

// NewStateManager creates a StateManager.
func NewStateManager(opts ...StateOption) (*StateManager, error) {
	o := &stateOptions{
		name:     defaultStateCookieName,
		secure:   true,
		ttl:      defaultStateTTL,
		capacity: defaultStateCapacity,
		now:      time.Now,
	}

	for _, opt := range opts {
		if opt != nil {
			opt(o)
		}
	}

	if o.name == "" {
		return nil, errors.New("oauth: state cookie name is required")
	}
	if !o.secure && strings.HasPrefix(o.name, "__Host-") {
		return nil, errors.New("oauth: __Host- cookie prefix requires Secure")
	}

	mint := nonces.New(
		nonces.WithTTL(o.ttl),
		nonces.WithCapacity(o.capacity),
		nonces.WithClock(o.now),
	)

	return &StateManager{
		name:   o.name,
		secure: o.secure,
		ttl:    o.ttl,
		now:    o.now,
		mint:   mint,
	}, nil
}

// Create mints a new opaque state value and returns the browser cookie the
// handler must set on the response. The same value should be supplied as the
// OAuth "state" parameter and as the OIDC "nonce" parameter.
func (sm *StateManager) Create() (*conceal.Text, *http.Cookie, error) {
	state, err := sm.mint.Create()
	if err != nil {
		return nil, nil, err
	}

	cookie := &http.Cookie{
		Name:     sm.name,
		Value:    state.Unveil(),
		Path:     "/",
		HttpOnly: true,
		Secure:   sm.secure,
		SameSite: http.SameSiteLaxMode,
		Expires:  sm.now().Add(sm.ttl),
		MaxAge:   int(sm.ttl.Seconds()),
	}

	return state, cookie, nil
}

// Verify checks that the callback state matches the state cookie on the
// request and consumes the single-use state record. On success it returns the
// expected ID-token nonce and a cookie that clears the state cookie.
func (sm *StateManager) Verify(r *http.Request, state string) (*conceal.Text, *http.Cookie, error) {
	if state == "" || r == nil {
		return nil, nil, ErrStateNotValid
	}

	cookie, err := r.Cookie(sm.name)
	if err != nil || cookie.Value == "" {
		return nil, nil, ErrStateNotValid
	}

	if subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(state)) != 1 {
		return nil, nil, ErrStateNotValid
	}

	token := conceal.New(state)
	if err := sm.mint.Consume(token); err != nil {
		return nil, nil, ErrStateNotValid
	}

	done := &http.Cookie{
		Name:     sm.name,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   sm.secure,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Unix(1, 0).UTC(),
		MaxAge:   -1,
	}

	return token, done, nil
}
