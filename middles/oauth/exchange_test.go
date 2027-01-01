package oauth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/shoenig/test/must"
)

func TestParseIDP(t *testing.T) {
	t.Parallel()

	t.Run("apple", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/?idp=apple", nil)
		result, err := ParseIDP(req)
		must.NoError(t, err)
		must.Eq(t, IDPApple, result)
	})

	t.Run("google", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/?idp=google", nil)
		result, err := ParseIDP(req)
		must.NoError(t, err)
		must.Eq(t, IDPGoogle, result)
	})

	t.Run("missing idp", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		result, err := ParseIDP(req)
		must.Error(t, err)
		must.Eq(t, IDP(""), result)
	})

	t.Run("duplicate idp", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/?idp=apple&idp=google", nil)
		result, err := ParseIDP(req)
		must.Error(t, err)
		must.Eq(t, IDP(""), result)
	})

	t.Run("unknown idp", func(t *testing.T) {
		for _, value := range []string{"microsoft", "Google", "evil", ""} {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/?idp="+value, nil)
			result, err := ParseIDP(req)
			must.ErrorIs(t, err, ErrUnknownIDP)
			must.Eq(t, IDP(""), result)
			must.False(t, strings.Contains(err.Error(), value) && value != "")
		}
	})

	t.Run("malformed query", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/?idp=%zz", nil)
		result, err := ParseIDP(req)
		must.Error(t, err)
		must.Eq(t, IDP(""), result)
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

	t.Run("access denied", func(t *testing.T) {
		req := httptest.NewRequestWithContext(
			t.Context(), http.MethodGet,
			"/?error=access_denied&code=&state=", nil,
		)
		code, state, err := ParseCodeState(req)
		must.ErrorIs(t, err, ErrAccessDenied)
		must.Eq(t, "", code)
		must.Eq(t, "", state)
	})

	t.Run("access denied without code or state", func(t *testing.T) {
		req := httptest.NewRequestWithContext(
			t.Context(), http.MethodGet,
			"/?error=access_denied", nil,
		)
		code, state, err := ParseCodeState(req)
		must.ErrorIs(t, err, ErrAccessDenied)
		must.Eq(t, "", code)
		must.Eq(t, "", state)
	})

	t.Run("unknown provider error is sanitized", func(t *testing.T) {
		raw := "evil<script>\nlong-" + strings.Repeat("x", 200)
		req := httptest.NewRequestWithContext(
			t.Context(), http.MethodGet,
			"/?error="+url.QueryEscape(raw), nil,
		)
		code, state, err := ParseCodeState(req)
		must.ErrorIs(t, err, ErrProviderError)
		must.Eq(t, ErrProviderError.Error(), err.Error())
		must.False(t, strings.Contains(err.Error(), "script"))
		must.False(t, strings.Contains(err.Error(), "xxxx"))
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

	t.Run("empty code", func(t *testing.T) {
		req := httptest.NewRequestWithContext(
			t.Context(), http.MethodGet,
			"/?code=&state=state-token-456", nil,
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

	t.Run("duplicate query values", func(t *testing.T) {
		req := httptest.NewRequestWithContext(
			t.Context(), http.MethodGet,
			"/?code=a&code=b&state=s", nil,
		)
		code, state, err := ParseCodeState(req)
		must.Error(t, err)
		must.Eq(t, "", code)
		must.Eq(t, "", state)
	})

	t.Run("malformed query", func(t *testing.T) {
		req := httptest.NewRequestWithContext(
			t.Context(), http.MethodGet,
			"/?code=%zz&state=s", nil,
		)
		code, state, err := ParseCodeState(req)
		must.Error(t, err)
		must.Eq(t, "", code)
		must.Eq(t, "", state)
	})
}
