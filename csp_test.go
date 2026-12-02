package webtools

import (
	"testing"

	"github.com/shoenig/test/must"
)

func Test_BuildCSP_default(t *testing.T) {
	t.Parallel()

	must.Eq(t, DefaultCSP, BuildCSP())
	must.Eq(t, DefaultCSP, BuildCSP(nil))
}

func Test_BuildCSP_scriptSrc(t *testing.T) {
	t.Parallel()

	got := BuildCSP(WithScriptSrc("https://cdn.jsdelivr.net"))
	want := "default-src 'self'; " +
		"script-src 'self' https://cdn.jsdelivr.net; " +
		"style-src 'self'; " +
		"style-src-attr 'unsafe-inline'; " +
		"img-src 'self'; " +
		"font-src 'self'; " +
		"connect-src 'self'; " +
		"form-action 'self'; " +
		"frame-ancestors 'none'; " +
		"base-uri 'none'; " +
		"object-src 'none'"
	must.Eq(t, want, got)
}

func Test_BuildCSP_multiple_origins(t *testing.T) {
	t.Parallel()

	got := BuildCSP(WithScriptSrc("https://cdn.example.com", "https://cdn2.example.com"))
	must.StrContains(t, got, "script-src 'self' https://cdn.example.com https://cdn2.example.com")
}

func Test_BuildCSP_multiple_directives(t *testing.T) {
	t.Parallel()

	got := BuildCSP(
		WithScriptSrc("https://cdn.example.com"),
		WithConnectSrc("https://api.example.com"),
	)

	must.StrContains(t, got, "script-src 'self' https://cdn.example.com")
	must.StrContains(t, got, "connect-src 'self' https://api.example.com")
}

func Test_BuildCSP_frameSrc(t *testing.T) {
	t.Parallel()

	got := BuildCSP(WithFrameSrc("https://example.com"))

	must.StrContains(t, got, "frame-src https://example.com")
	must.StrHasSuffix(t, "frame-src https://example.com", got)
}

func Test_BuildCSP_withCSP(t *testing.T) {
	t.Parallel()

	const custom = "default-src 'self'; script-src 'self' https://cdn.example.com"

	got := BuildCSP(WithCSP(custom))
	must.Eq(t, custom, got)
}
