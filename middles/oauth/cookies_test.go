package oauth

import (
	"net/http"
	"testing"
	"time"

	"github.com/shoenig/go-conceal"
	"github.com/shoenig/test/must"
)

func testNow() time.Time {
	return time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC)
}

type rowid uint // example of Unique type

func TestNewCookieFactory_Validation(t *testing.T) {
	t.Parallel()

	t.Run("defaults", func(t *testing.T) {
		cf, err := NewCookieFactory()
		must.NoError(t, err)
		cookie := cf.Create(conceal.New("token"), time.Hour)
		must.Eq(t, defaultCookieName, cookie.Name)
		must.True(t, cookie.Secure)
	})

	t.Run("empty name", func(t *testing.T) {
		_, err := NewCookieFactory(WithCookieName(""))
		must.Error(t, err)
	})

	t.Run("insecure requires non-host name", func(t *testing.T) {
		_, err := NewCookieFactory(WithCookieSecure(false))
		must.Error(t, err)

		cf, err := NewCookieFactory(WithCookieName("session"), WithCookieSecure(false))
		must.NoError(t, err)
		cookie := cf.Create(conceal.New("token"), time.Hour)
		must.False(t, cookie.Secure)
	})

	t.Run("custom name", func(t *testing.T) {
		cf, err := NewCookieFactory(WithCookieName("session-id"))
		must.NoError(t, err)
		cookie := cf.Create(conceal.New("token"), time.Hour)
		must.Eq(t, "session-id", cookie.Name)
	})
}

func TestCookieFactory_Create(t *testing.T) {
	t.Parallel()

	cf, err := NewCookieFactory(WithCookieClock(testNow))
	must.NoError(t, err)

	token := conceal.New("secret-token")
	ttl := 2 * time.Hour
	cookie := cf.Create(token, ttl)

	must.Eq(t, defaultCookieName, cookie.Name)
	must.Eq(t, "secret-token", cookie.Value)
	must.Eq(t, "/", cookie.Path)
	must.True(t, cookie.HttpOnly)
	must.Eq(t, http.SameSiteLaxMode, cookie.SameSite)
	must.Eq(t, testNow().Add(ttl), cookie.Expires)
	must.Eq(t, 2*60*60, cookie.MaxAge)
}

func TestCookieFactory_Expire(t *testing.T) {
	t.Parallel()

	cf, err := NewCookieFactory(WithCookieName("session-id"), WithCookieClock(testNow))
	must.NoError(t, err)

	cookie := cf.Expire()
	must.Eq(t, "session-id", cookie.Name)
	must.Eq(t, "", cookie.Value)
	must.Eq(t, "/", cookie.Path)
	must.True(t, cookie.HttpOnly)
	must.True(t, cookie.Secure)
	must.Eq(t, http.SameSiteLaxMode, cookie.SameSite)
	must.True(t, cookie.MaxAge < 0)
	must.Eq(t, time.Unix(1, 0).UTC(), cookie.Expires)
}
