package oauth

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/shoenig/test/must"
)

func TestParseIDP(t *testing.T) {
	t.Parallel()

	t.Run("success", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/?idp=google", nil)
		result := ParseIDP(req)
		must.Eq(t, "google", result)
	})

	t.Run("missing idp panics", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		must.Panic(t, func() {
			ParseIDP(req)
		})
	})
}

func TestParseCodeState(t *testing.T) {
	t.Parallel()

	t.Run("success with code and state", func(t *testing.T) {
		req := httptest.NewRequestWithContext(
			t.Context(), http.MethodGet,
			"/?code=auth-code-123&state=state-token-456", nil,
		)
		code, state, err := ParseCodeState(req)
		must.NoError(t, err)
		must.Eq(t, "auth-code-123", code)
		must.Eq(t, "state-token-456", state)
	})

	t.Run("error returned from provider", func(t *testing.T) {
		req := httptest.NewRequestWithContext(
			t.Context(), http.MethodGet,
			"/?error=access_denied&code=&state=", nil,
		)
		code, state, err := ParseCodeState(req)
		must.Error(t, err)
		must.Eq(t, "access_denied", err.Error())
		must.Eq(t, "", code)
		must.Eq(t, "", state)
	})

	t.Run("error from provider without code or state", func(t *testing.T) {
		req := httptest.NewRequestWithContext(
			t.Context(), http.MethodGet,
			"/?error=access_denied", nil,
		)
		code, state, err := ParseCodeState(req)
		must.Error(t, err)
		must.Eq(t, "", code)
		must.Eq(t, "", state)
	})

	t.Run("missing code", func(t *testing.T) {
		req := httptest.NewRequestWithContext(
			t.Context(), http.MethodGet,
			"/?state=state-token-456", nil,
		)
		code, state, err := ParseCodeState(req)
		must.Error(t, err)
		must.Eq(t, "", code)
		must.Eq(t, "", state)
	})

	t.Run("missing state", func(t *testing.T) {
		req := httptest.NewRequestWithContext(
			t.Context(), http.MethodGet,
			"/?code=auth-code-123", nil,
		)
		code, state, err := ParseCodeState(req)
		must.Error(t, err)
		must.Eq(t, "", code)
		must.Eq(t, "", state)
	})
}
