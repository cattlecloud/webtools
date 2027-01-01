package middles

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/shoenig/go-conceal"
	"github.com/shoenig/test/must"
)

type fakeSessions struct {
	ids       map[string]int
	refreshed *http.Cookie
}

func (f *fakeSessions) Create(int, time.Duration) *http.Cookie {
	return nil
}

func (f *fakeSessions) Lookup(token *conceal.Text) (int, *http.Cookie, error) {
	if token == nil || token.IsZero() {
		return 0, nil, errors.New("no session")
	}
	id, ok := f.ids[token.Unveil()]
	if !ok {
		return 0, nil, errors.New("no session")
	}
	return id, f.refreshed, nil
}

func (f *fakeSessions) Delete(*conceal.Text) error {
	return nil
}

type sessionResult struct {
	called bool
	active bool
	id     int
	token  string
}

func newSessionHandler(sessions Sessions[int]) (http.Handler, *sessionResult) {
	result := new(sessionResult)
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		result.called = true
		s := GetSession[int](r)
		result.active = s.Active()
		result.id = s.Identity()
		if tok := s.Token(); tok != nil {
			result.token = tok.Unveil()
		}
	})
	handler := &SetSession[int]{
		SessionCookieName: "session",
		Sessions:          sessions,
		Next:              next,
	}
	return handler, result
}

func TestSetSession_ValidCookie(t *testing.T) {
	t.Parallel()

	sessions := &fakeSessions{
		ids: map[string]int{"good-token": 42},
	}
	handler, result := newSessionHandler(sessions)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: "good-token"})
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	must.True(t, result.called)
	must.True(t, result.active)
	must.Eq(t, 42, result.id)
	must.Eq(t, "good-token", result.token)
	must.Eq(t, 0, len(rec.Result().Cookies()))
}

func TestSetSession_InvalidCookies(t *testing.T) {
	t.Parallel()

	sessions := &fakeSessions{
		ids: map[string]int{"good-token": 42},
	}

	t.Run("missing cookie", func(t *testing.T) {
		handler, result := newSessionHandler(sessions)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		must.True(t, result.called)
		must.False(t, result.active)
	})

	t.Run("empty cookie", func(t *testing.T) {
		handler, result := newSessionHandler(sessions)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.AddCookie(&http.Cookie{Name: "session", Value: ""})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		must.True(t, result.called)
		must.False(t, result.active)
	})

	t.Run("unknown token", func(t *testing.T) {
		handler, result := newSessionHandler(sessions)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.AddCookie(&http.Cookie{Name: "session", Value: "forged-token"})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		must.True(t, result.called)
		must.False(t, result.active)
	})

	t.Run("legacy json cookie cannot forge identity", func(t *testing.T) {
		handler, result := newSessionHandler(sessions)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.AddCookie(&http.Cookie{
			Name:  "session",
			Value: `{"token":"good-token","user_id":999}`,
		})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		must.True(t, result.called)
		must.False(t, result.active)
	})
}

func TestSetSession_RefreshedCookie(t *testing.T) {
	t.Parallel()

	refreshed := &http.Cookie{
		Name:   "session",
		Value:  "good-token",
		MaxAge: 3600,
	}
	sessions := &fakeSessions{
		ids:       map[string]int{"good-token": 42},
		refreshed: refreshed,
	}
	handler, result := newSessionHandler(sessions)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: "good-token"})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	must.True(t, result.active)
	must.Eq(t, 42, result.id)

	cookies := rec.Result().Cookies()
	must.Eq(t, 1, len(cookies))
	must.Eq(t, "session", cookies[0].Name)
	must.Eq(t, "good-token", cookies[0].Value)
	must.Eq(t, 3600, cookies[0].MaxAge)
}
