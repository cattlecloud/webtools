package oauth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"cattlecloud.net/go/webtools/middles/oauth/nonces"
	"github.com/shoenig/test/must"
)

type stateClock struct {
	now time.Time
}

func newStateClock() *stateClock {
	return &stateClock{now: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
}

func (c *stateClock) Now() time.Time {
	return c.now
}

func (c *stateClock) Advance(d time.Duration) {
	c.now = c.now.Add(d)
}

func withStateClock(clock *stateClock) StateOption {
	return func(o *stateOptions) {
		o.now = clock.Now
	}
}

func mustRequestWithCookie(t *testing.T, name, value string) *http.Request {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/callback", nil)
	req.AddCookie(&http.Cookie{Name: name, Value: value})
	return req
}

func TestNewStateManager_Validation(t *testing.T) {
	t.Parallel()

	m, err := NewStateManager()
	must.NoError(t, err)
	must.NotNil(t, m)

	_, err = NewStateManager(WithStateCookieName(""))
	must.Error(t, err)

	_, err = NewStateManager(WithStateSecure(false))
	must.Error(t, err) // default __Host- name requires Secure

	_, err = NewStateManager(WithStateCookieName("oauth_state"), WithStateSecure(false))
	must.NoError(t, err)
}

func TestStateManager_Create(t *testing.T) {
	t.Parallel()

	clock := newStateClock()
	ttl := 5 * time.Minute
	m, err := NewStateManager(
		WithStateTTL(ttl),
		withStateClock(clock),
	)
	must.NoError(t, err)

	state, cookie, err := m.Create()
	must.NoError(t, err)
	must.NotNil(t, state)
	must.NotNil(t, cookie)

	must.UUIDv4(t, state.Unveil())
	must.Eq(t, defaultStateCookieName, cookie.Name)
	must.Eq(t, state.Unveil(), cookie.Value)
	must.Eq(t, "/", cookie.Path)
	must.True(t, cookie.HttpOnly)
	must.True(t, cookie.Secure)
	must.Eq(t, http.SameSiteLaxMode, cookie.SameSite)
	must.Eq(t, clock.now.Add(ttl), cookie.Expires)
	must.Eq(t, int(ttl.Seconds()), cookie.MaxAge)
}

func TestStateManager_Verify(t *testing.T) {
	t.Parallel()

	clock := newStateClock()
	m, err := NewStateManager(withStateClock(clock))
	must.NoError(t, err)

	state, cookie, err := m.Create()
	must.NoError(t, err)

	req := mustRequestWithCookie(t, cookie.Name, cookie.Value)
	nonce, done, err := m.Verify(req, state.Unveil())
	must.NoError(t, err)
	must.Eq(t, state.Unveil(), nonce.Unveil())
	must.NotNil(t, done)
	must.Eq(t, defaultStateCookieName, done.Name)
	must.Eq(t, "", done.Value)
	must.True(t, done.MaxAge < 0)
	must.True(t, done.Secure)
	must.True(t, done.HttpOnly)

	// replay fails
	_, _, err = m.Verify(req, state.Unveil())
	must.ErrorIs(t, err, ErrStateNotValid)
}

func TestStateManager_VerifyFailures(t *testing.T) {
	t.Parallel()

	clock := newStateClock()
	m, err := NewStateManager(withStateClock(clock))
	must.NoError(t, err)

	state, cookie, err := m.Create()
	must.NoError(t, err)

	t.Run("empty-state", func(t *testing.T) {
		req := mustRequestWithCookie(t, cookie.Name, cookie.Value)
		_, _, err := m.Verify(req, "")
		must.ErrorIs(t, err, ErrStateNotValid)
	})

	t.Run("missing-cookie", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/callback", nil)
		_, _, err := m.Verify(req, state.Unveil())
		must.ErrorIs(t, err, ErrStateNotValid)
	})

	t.Run("mismatched-cookie-does-not-consume", func(t *testing.T) {
		req := mustRequestWithCookie(t, cookie.Name, "different-value")
		_, _, err := m.Verify(req, state.Unveil())
		must.ErrorIs(t, err, ErrStateNotValid)

		// the original state is still usable with the right cookie
		goodReq := mustRequestWithCookie(t, cookie.Name, cookie.Value)
		_, _, err = m.Verify(goodReq, state.Unveil())
		must.NoError(t, err)
	})

	t.Run("unknown-state", func(t *testing.T) {
		unknown := "11111111-2222-3333-4444-555555555555"
		req := mustRequestWithCookie(t, defaultStateCookieName, unknown)
		_, _, err := m.Verify(req, unknown)
		must.ErrorIs(t, err, ErrStateNotValid)
	})
}

func TestStateManager_Expiry(t *testing.T) {
	t.Parallel()

	clock := newStateClock()
	m, err := NewStateManager(
		WithStateTTL(5*time.Minute),
		withStateClock(clock),
	)
	must.NoError(t, err)

	state, cookie, err := m.Create()
	must.NoError(t, err)

	clock.Advance(5 * time.Minute)
	req := mustRequestWithCookie(t, cookie.Name, cookie.Value)
	_, _, err = m.Verify(req, state.Unveil())
	must.ErrorIs(t, err, ErrStateNotValid)
}

func TestStateManager_Capacity(t *testing.T) {
	t.Parallel()

	clock := newStateClock()
	m, err := NewStateManager(
		WithStateCapacity(1),
		WithStateTTL(5*time.Minute),
		withStateClock(clock),
	)
	must.NoError(t, err)

	_, cookie, err := m.Create()
	must.NoError(t, err)

	_, _, err = m.Create()
	must.ErrorIs(t, err, nonces.ErrCapacity)

	// expire the entry and sweep via Create
	clock.Advance(6 * time.Minute)
	_, _, err = m.Create()
	must.NoError(t, err)
	must.Eq(t, defaultStateCookieName, cookie.Name)
}
