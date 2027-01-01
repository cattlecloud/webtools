package oauth

import (
	"testing"
	"time"

	"github.com/shoenig/go-conceal"
	"github.com/shoenig/test/must"
)

// mockCache provides an in-memory implementation of the Cache interface
type mockCache struct {
	storage map[string]rowid
	puts    []time.Duration
}

func newMockCache() *mockCache {
	return &mockCache{storage: make(map[string]rowid)}
}

func (m *mockCache) Get(token *conceal.Text) (rowid, bool) {
	if token == nil || token.IsZero() {
		return 0, false
	}
	id, ok := m.storage[token.Unveil()]
	return id, ok
}

func (m *mockCache) Put(token *conceal.Text, id rowid, ttl time.Duration) {
	if token == nil || token.IsZero() {
		return
	}
	m.storage[token.Unveil()] = id
	m.puts = append(m.puts, ttl)
}

func (m *mockCache) Delete(token *conceal.Text) error {
	if token == nil || token.IsZero() {
		return nil
	}
	delete(m.storage, token.Unveil())
	return nil
}

func TestNewSessions_Validation(t *testing.T) {
	t.Parallel()

	cookies, err := NewCookieFactory()
	must.NoError(t, err)

	_, err = NewSessions[rowid](nil, newMockCache())
	must.Error(t, err)

	_, err = NewSessions[rowid](cookies, nil)
	must.Error(t, err)

	sessions, err := NewSessions(cookies, newMockCache())
	must.NoError(t, err)
	must.NotNil(t, sessions)
}

func TestSessions_Create(t *testing.T) {
	t.Parallel()

	cache := newMockCache()
	cookies, err := NewCookieFactory(WithCookieClock(testNow))
	must.NoError(t, err)
	sessions, err := NewSessions[rowid](cookies, cache)
	must.NoError(t, err)

	id := rowid(12345)
	ttl := 1 * time.Hour
	cookie := sessions.Create(id, ttl)

	must.NotNil(t, cookie)
	must.Eq(t, defaultCookieName, cookie.Name)
	must.UUIDv4(t, cookie.Value)

	// cookie contains only the opaque token, not the user ID
	storedID, exists := cache.Get(conceal.New(cookie.Value))
	must.True(t, exists)
	must.Eq(t, id, storedID)
}

func TestSessions_Lookup(t *testing.T) {
	t.Parallel()

	cookies, err := NewCookieFactory()
	must.NoError(t, err)
	cache := newMockCache()
	sessions, err := NewSessions[rowid](cookies, cache)
	must.NoError(t, err)

	id := rowid(12345)
	token := conceal.UUIDv4()
	cache.Put(token, id, time.Hour)

	gotID, refreshed, err := sessions.Lookup(token)
	must.NoError(t, err)
	must.Eq(t, id, gotID)
	must.Nil(t, refreshed)

	unknown := conceal.UUIDv4()
	_, _, err = sessions.Lookup(unknown)
	must.ErrorIs(t, err, ErrNotFound)

	_, _, err = sessions.Lookup(conceal.New(""))
	must.ErrorIs(t, err, ErrNotFound)

	_, _, err = sessions.Lookup(nil)
	must.ErrorIs(t, err, ErrNotFound)
}

func TestSessions_IdleTimeout(t *testing.T) {
	t.Parallel()

	cookies, err := NewCookieFactory()
	must.NoError(t, err)
	cache := newMockCache()
	sessions, err := NewSessions(
		cookies,
		cache,
		WithSessionIdleTimeout(30*time.Minute),
	)
	must.NoError(t, err)

	// initial TTL is capped at idle timeout
	id := rowid(12345)
	cookie := sessions.Create(id, 24*time.Hour)
	must.Eq(t, 30*60, cookie.MaxAge)
	must.Eq(t, []time.Duration{30 * time.Minute}, cache.puts)

	cache.puts = nil
	token := conceal.New(cookie.Value)

	gotID, refreshed, err := sessions.Lookup(token)
	must.NoError(t, err)
	must.Eq(t, id, gotID)
	must.NotNil(t, refreshed)
	must.Eq(t, cookie.Value, refreshed.Value)
	must.Eq(t, 30*60, refreshed.MaxAge)
	must.Eq(t, []time.Duration{30 * time.Minute}, cache.puts)
}

func TestSessions_Delete(t *testing.T) {
	t.Parallel()

	cookies, err := NewCookieFactory()
	must.NoError(t, err)
	cache := newMockCache()
	sessions, err := NewSessions[rowid](cookies, cache)
	must.NoError(t, err)

	id := rowid(12345)
	token := conceal.UUIDv4()
	cache.Put(token, id, 1*time.Hour)

	err = sessions.Delete(token)
	must.NoError(t, err)

	_, _, err = sessions.Lookup(token)
	must.ErrorIs(t, err, ErrNotFound)
}

func TestSessions_Rotate(t *testing.T) {
	t.Parallel()

	cookies, err := NewCookieFactory()
	must.NoError(t, err)
	cache := newMockCache()
	sessions, err := NewSessions[rowid](cookies, cache)
	must.NoError(t, err)

	id := rowid(12345)
	oldToken := conceal.UUIDv4()
	cache.Put(oldToken, id, 1*time.Hour)

	cookie, err := sessions.Rotate(oldToken, time.Hour)
	must.NoError(t, err)
	must.NotNil(t, cookie)
	must.UUIDv4(t, cookie.Value)
	must.NotEq(t, oldToken.Unveil(), cookie.Value)

	// new token resolves to the same identity
	newToken := conceal.New(cookie.Value)
	gotID, _, err := sessions.Lookup(newToken)
	must.NoError(t, err)
	must.Eq(t, id, gotID)

	// old token is invalid
	_, _, err = sessions.Lookup(oldToken)
	must.ErrorIs(t, err, ErrNotFound)

	// rotating an unknown token fails
	_, err = sessions.Rotate(conceal.UUIDv4(), time.Hour)
	must.ErrorIs(t, err, ErrNotFound)
}

func TestSessions_Logout(t *testing.T) {
	t.Parallel()

	cookies, err := NewCookieFactory()
	must.NoError(t, err)
	cache := newMockCache()
	sessions, err := NewSessions[rowid](cookies, cache)
	must.NoError(t, err)

	id := rowid(12345)
	token := conceal.UUIDv4()
	cache.Put(token, id, 1*time.Hour)

	expired, err := sessions.Logout(token)
	must.NoError(t, err)
	must.NotNil(t, expired)
	must.True(t, expired.MaxAge < 0)
	must.Eq(t, "", expired.Value)

	_, _, err = sessions.Lookup(token)
	must.ErrorIs(t, err, ErrNotFound)
}

func TestSessions_WithVolatileCache(t *testing.T) {
	t.Parallel()

	cookies, err := NewCookieFactory(WithCookieClock(testNow))
	must.NoError(t, err)
	cache := NewVolatileCache[rowid](10)
	sessions, err := NewSessions(cookies, cache)
	must.NoError(t, err)

	cookie := sessions.Create(rowid(42), time.Hour)
	id, refreshed, err := sessions.Lookup(conceal.New(cookie.Value))
	must.NoError(t, err)
	must.Eq(t, rowid(42), id)
	must.Nil(t, refreshed)
}
